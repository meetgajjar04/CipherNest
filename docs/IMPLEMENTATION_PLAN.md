# CipherNest — Implementation Plan and Traceability

Status: delivered baseline for 1.0.0. This document maps every requirement in
[REQUIREMENTS.md](REQUIREMENTS.md) to the modules that implement it and the tests that exercise it.
Verification evidence (commands run, results, and what was not run) lives in
[PROJECT_STATUS.md](PROJECT_STATUS.md); design rationale lives in the linked design docs and
[adr/](adr/).

Paths are relative to the repository root unless noted. "GUI" tests are in `tests/gui/`,
"integration" in `tests/integration/`, and "unit" in `tests/unit/`. Test class names are abbreviated
as `Module::Class` where useful; individual test names are given when a class covers several
requirements.

## 1. Delivered Work Breakdown

| Phase | Scope | Main outputs |
|-------|-------|--------------|
| 0. Foundation | Project metadata, constants, error hierarchy, paths, logging, permissions | `pyproject.toml`, `core/`, `platform/paths.py`, `platform/permissions.py`, `utils/` |
| 1. Cryptography | KDF, AEAD/HKDF, key hierarchy, recovery codec, generator/strength | `security/` (`kdf.py`, `aead.py`, `keys.py`, `recovery.py`, `generator.py`, `strength.py`) |
| 2. Storage | SQLite wrapper, settings, forward-only migrations, repositories | `database/`, `models/` |
| 3. Services | Auth/session/lock, vault CRUD/search/attachments/rotation, backups/snapshots/restore, audit, breach, CSV/export, clipboard, controller | `services/` |
| 4. Product UI | Auth flow, shell/navigation, items browser/editor, authenticator, security center, generator, settings/dialogs, worker | `ui/`, `main.py`, `run_ciphernest.py` |
| 5. Platform integration | Single-instance lock, OS session/suspend monitor, autostart, Qt clipboard | `platform/` |
| 6. Quality | Unit, integration, GUI suites; lint/type/security tooling; CI | `tests/`, `.github/workflows/ci.yml`, `.pre-commit-config.yaml` |
| 7. Packaging | Windows PyInstaller bundle and Inno Setup script; Linux bundle/AppImage/Flatpak definitions; asset generator | `packaging/`, `scripts/generate_assets.py`, `.github/workflows/release.yml` |
| 8. Documentation | Design, security, UI, testing, build, and status docs; ADRs; screenshots | `docs/`, `docs/adr/`, `docs/screenshots/`, `README.md`, `SECURITY.md`, `CONTRIBUTING.md`, `CHANGELOG.md` |

Out of scope for 1.0.0 (planned/roadmap only): OS-keychain or device-bound quick unlock, browser
extension/autofill, multiple vaults, sync, passkeys/FIDO2/hardware-key unlock, mobile apps, code
signing, reproducible builds, auto-update, and an independent security audit. See
[ROADMAP.md](ROADMAP.md).

## 2. Functional Requirements Traceability

### 2.1 Authentication and session

| ID | Implementation | Automated tests |
|----|----------------|-----------------|
| FR-AUTH-01 | `services/auth.py::AuthService.setup`; `ui/auth.py` (step 2 acknowledgement gates setup); `services/controller.py::setup_vault` | integration `test_auth_and_controller.py::TestSetupAndUnlock.test_setup_creates_unlocked_vault`, `test_cannot_setup_twice`; GUI `test_auth_flow.py::test_fresh_install_shows_welcome_and_never_autostarts_setup`, `test_full_setup_flow_with_recovery_key_acknowledgement`, `test_back_from_recovery_step_discards_the_key` |
| FR-AUTH-02 | `security/strength.py::ensure_master_password`; `ui/auth.py` local validation | unit `test_generator_strength.py::TestStrengthAndPolicy`; integration `TestSetupAndUnlock.test_setup_rejects_weak_or_mismatched_password`; GUI `test_auth_flow.py::test_setup_validation_errors_are_shown_inline` |
| FR-AUTH-03 | `services/auth.py::unlock`; `security/keys.py`; `ui/worker.py::error_message` | unit `test_security_primitives.py::TestKeyHierarchy`; integration `TestSetupAndUnlock.test_unlock_rejects_wrong_password_and_unknown_method`, `test_unlock_failure_records_event_without_secret`; GUI `test_auth_flow.py::test_unlock_with_wrong_then_correct_password` |
| FR-AUTH-04 | `security/recovery.py`; `services/auth.py::unlock` (method `recovery`) | unit `TestRecoveryKey`; integration `TestSetupAndUnlock.test_unlock_with_recovery_key`; GUI `test_unlock_with_recovery_key_ignores_formatting` |
| FR-AUTH-05 | `services/auth.py::AuthThrottle`; `ui/auth.py` error display | integration `TestThrottle.test_third_failure_triggers_incremental_delay`, `test_throttle_backoff_caps_at_thirty_seconds`; GUI `test_unlock_with_wrong_then_correct_password` |
| FR-AUTH-06 | `services/controller.py::lock`; `UnlockedSession.close`; `services/clipboard.py::ClipboardManager.lock`; `ui/app.py::ApplicationWindow.lock`; `ui/shell.py::clear_sensitive_state` | integration `TestSetupAndUnlock.test_lock_clears_session_and_unlock_restores_data`; unit `test_clipboard_session.py::TestClipboardManager`; GUI `test_shell_navigation.py::test_manual_lock_clears_ui_state_clipboard_and_reveals` |
| FR-AUTH-07 | `services/session.py::SessionTimeout`; `ui/shell.py` 1 s tick; `services/settings.py` | unit `TestSessionTimeout`; GUI `test_shell_navigation.py::test_idle_auto_lock_fires_from_shell_tick`, `test_activity_events_touch_the_session_timeout`, `test_auto_lock_settings_update_shell_caption`; `test_auth_flow.py::test_recovery_unlock_on_locked_window_then_auto_lock_returns_to_auth` |
| FR-AUTH-08 | `platform/session_monitor.py::SessionMonitor`; `ui/shell.py::_on_os_event`; `ui/app.py` wiring | GUI `test_shell_navigation.py::test_os_lock_and_suspend_hooks_lock_when_enabled`, `test_os_lock_hooks_can_be_disabled_in_settings` (hook delivery is simulated) and unit `test_platform_layer.py` (native Windows message filter mapping, `SessionMonitor` register/unregister/failure behavior, Linux D-Bus signals with a fake bus); real OS notification delivery and Linux D-Bus runtime are not automated |
| FR-AUTH-09 | `services/auth.py::change_password`; `ui/dialogs.py::ChangePasswordDialog` | integration `TestReauthAndCredentials.test_change_password_keeps_data_and_recovery`, `test_change_password_validation`; GUI `test_settings_backup_ui.py::test_change_password_dialog_validates_and_changes_credentials` |
| FR-AUTH-10 | `services/auth.py::regenerate_recovery`; `ui/dialogs.py::RegenerateRecoveryDialog` | integration `TestReauthAndCredentials.test_regenerate_recovery_key_invalidates_old_key`; GUI `test_regenerate_recovery_dialog_flow_and_early_close` |
| FR-AUTH-11 | `services/controller.py::reset_password_with_recovery`; `services/auth.py::reset_password_with_recovery`; `ui/auth.py` reset page | integration `TestReauthAndCredentials.test_reset_password_with_recovery_unlocks_and_swaps_password`, `test_reset_password_validation`; GUI `test_auth_flow.py::test_reset_password_with_recovery_key_then_unlock_with_new_password` |
| FR-AUTH-12 | `services/vault.py::rotate_data_key`; `services/attachments.py::reencrypt_file`; `ui/dialogs.py::RotateKeyDialog` | integration `test_vault_operations.py::TestRotation.test_rotate_data_key_reencrypts_records_and_attachments`, `test_rotation_requires_password`; GUI `test_settings_backup_ui.py::test_rotate_key_dialog_reencrypts_records_and_attachments` |
| FR-AUTH-13 | `security/keys.py` (AAD bound to `vault_id`); `services/backup.py` restore validation; `database/migrations.py` | unit `TestKeyHierarchy.test_vek_and_dek_wrapping_bound_to_context`; integration `test_backup_restore.py::TestRestore.test_restore_manual_backup_reverts_data`, `TestArchiveValidation.test_modified_manifest_vault_id_mismatch_rejected`; GUI `test_locked_restore_from_manual_backup_replaces_vault_and_requires_unlock` |

### 2.2 Vault records

| ID | Implementation | Automated tests |
|----|----------------|-----------------|
| FR-VAULT-01 | `models/vault.py::VaultRecord`; `services/vault.py` CRUD; `ui/pages/items.py`, `ui/pages/editor.py` | integration `test_vault_operations.py::TestRecordCrud`; GUI `test_records_ui.py` (editor and items-page create/edit/delete tests) |
| FR-VAULT-02 | `models/vault.py` login fields; `ui/pages/editor.py` login section; `ui/pages/items.py::_build_login_detail` | unit `test_models_and_export.py::TestVaultRecord.test_valid_login_round_trip`; integration `TestRecordCrud`; GUI `test_editor_dialog_creates_login_with_totp_tags_and_custom_fields`, `test_items_page_creates_record_through_editor_dialog` |
| FR-VAULT-03 | `models/vault.py` (`body`), editor secure-note section, items detail | unit `TestVaultRecord`; GUI `test_editor_dialog_type_switching_shows_matching_section` |
| FR-VAULT-04 | `models/vault.py` card fields; editor card section; items detail | unit `TestVaultRecord`; GUI `test_editor_dialog_type_switching_shows_matching_section` |
| FR-VAULT-05 | `models/vault.py` identity fields; editor identity section; items detail | unit `TestVaultRecord`; GUI `test_editor_dialog_type_switching_shows_matching_section` |
| FR-VAULT-06 | `models/totp.py::TotpConfig`; editor TOTP controls; items/authenticator detail | unit `test_totp.py::TestTotpConfig`; GUI `test_editor_dialog_creates_login_with_totp_tags_and_custom_fields`, `test_editor_dialog_totp_default_type_preset` |
| FR-VAULT-07 | `models/vault.py::CustomField`; editor custom-fields section | unit `TestVaultRecord.test_custom_fields_and_attachment_descriptor_validation`; GUI `test_editor_dialog_requires_label_on_non_blank_custom_field` |
| FR-VAULT-08 | `ui/components.py` (`PasswordField`, reveal), `ui/pages/items.py::_secret_row`; `services/clipboard.py` | GUI `test_shell_navigation.py::test_search_box_focus_shortcut_and_escape_hides_reveals`, `test_manual_lock_clears_ui_state_clipboard_and_reveals`; unit `TestClipboardManager` |
| FR-VAULT-09 | `services/vault.py::filter_records`; `ui/shell.py` global search | integration `TestSearchAndFilters.test_search_tokens_and_scopes`, `test_unknown_scope_rejected`; GUI `test_shell_navigation.py::test_items_pages_filter_by_scope_favorites_and_search` |
| FR-VAULT-10 | `ui/pages/items.py::SCOPES`/`TYPE_FILTERS`; `ui/shell.py::NAV_ITEMS` | GUI `test_shell_navigation.py::test_navigation_switches_pages_and_active_button`, `test_items_pages_filter_by_scope_favorites_and_search`; `test_records_ui.py::test_items_page_attachments_scope_lists_and_searches` |
| FR-VAULT-11 | `services/vault.py::duplicate_hint`; `services/security_audit.py::_duplicate_key` | integration `TestRecordCrud.test_duplicate_hint`; unit `test_audit_breach.py::TestSecurityAudit.test_duplicate_logins_detected_across_www_and_scheme`, `test_duplicate_uses_title_when_url_missing` |
| FR-VAULT-12 | `models/vault.py`; `services/vault.py::set_favorite`, `update_record`; items page actions | unit `TestVaultRecord.test_too_many_tags_rejected`; integration `TestRecordCrud`, `test_password_change_updates_password_changed_at`, `test_non_login_clears_password_changed_at`; GUI `test_items_page_toggles_favorite` |
| FR-VAULT-13 | `services/vault.py::delete_record`, `delete_attachment`; `ui/pages/items.py` confirmations | integration `TestAttachments.test_delete_record_removes_attachment_files`, `TestRecordCrud.test_favorite_and_delete`; GUI `test_items_page_deletes_record_after_confirmation`, `test_items_page_delete_is_cancelled_when_not_confirmed`, `test_items_page_attachment_add_export_and_delete` |
| FR-VAULT-14 | `core/constants.py` limits; validators in `models/vault.py` | unit `TestVaultRecord` (`test_title_is_trimmed_and_required`, `test_unknown_fields_and_type_rejected`, `test_multiline_fields_reject_nul_and_allow_newlines`, `test_too_many_tags_rejected`, `test_custom_fields_and_attachment_descriptor_validation`) |

### 2.3 Generator and strength

| ID | Implementation | Automated tests |
|----|----------------|-----------------|
| FR-GEN-01 | `security/generator.py::generate_password`; `ui/pages/generator.py` | unit `test_generator_strength.py::TestPasswordGenerator`; GUI `test_pages_ui.py::test_generator_defaults_copy_and_regenerate`, `test_generator_password_options_and_invalid_combination` |
| FR-GEN-02 | `security/generator.py` (`excluded_chars`, `custom_chars`, `require_each`) | unit `TestPasswordGenerator.test_exclude_ambiguous_and_custom_chars`, `test_custom_only_pool`, `test_require_each_false_allows_single_class`, `test_invalid_constraints_rejected`; GUI `test_generator_password_options_and_invalid_combination` |
| FR-GEN-03 | `security/generator.py::generate_passphrase`; bundled `assets/eff_large_wordlist.txt` | unit `TestWordlist`, `TestPassphraseGenerator`; GUI `test_generator_passphrase_mode_separators_and_word_counts`, `test_generator_passphrase_without_selectable_chars_is_rejected` |
| FR-GEN-04 | `security/generator.py` (`secrets` module only) | unit `TestPasswordGenerator.test_generated_passwords_are_unique`, `test_invalid_lengths_rejected`, `test_invalid_constraints_rejected`; code inspection (no `random` imports in `security/`) |
| FR-GEN-05 | `security/strength.py` (zxcvbn); `ui/pages/generator.py` entropy label/`StrengthMeter` | unit `TestStrengthAndPolicy`; GUI `test_generator_defaults_copy_and_regenerate` |

### 2.4 Security Center

| ID | Implementation | Automated tests |
|----|----------------|-----------------|
| FR-SEC-01 | `services/security_audit.py` (`WEAK_SCORE_THRESHOLD = 3`, zxcvbn); `ui/pages/security.py` | unit `test_audit_breach.py::TestSecurityAudit.test_weak_password_detected_and_penalized`; GUI `test_pages_ui.py::test_security_center_local_audit_counts_filters_and_review` |
| FR-SEC-02 | `services/security_audit.py` reused-password analysis | unit `TestSecurityAudit.test_reused_password_detected_and_penalized`; GUI `test_security_center_local_audit_counts_filters_and_review` |
| FR-SEC-03 | `services/security_audit.py` (`OLD_PASSWORD_DAYS = 180`) | unit `TestSecurityAudit.test_old_password_detected_at_threshold` |
| FR-SEC-04 | `services/security_audit.py::_duplicate_key` | unit `TestSecurityAudit.test_duplicate_logins_detected_across_www_and_scheme`, `test_duplicate_uses_title_when_url_missing` |
| FR-SEC-05 | `services/security_audit.py` score and recommendations; `ui/pages/security.py` | unit `TestSecurityAudit` (score, ordering, zero floor tests); GUI `test_security_center_local_audit_counts_filters_and_review` |
| FR-SEC-06 | `services/breach.py::BreachChecker`; `services/settings.py`; `services/controller.py::run_breach_check`; `ui/pages/security.py` | unit `TestBreachHashProtocol`, `TestBreachChecker`; integration `test_vault_operations.py::TestBreachAndExport.test_breach_check_requires_opt_in`; GUI `test_security_center_breach_check_disabled_by_default`, `test_security_center_breach_check_requires_opt_in_and_renders_findings`, `test_security_center_breach_check_network_error_is_shown_safely` |

### 2.5 Authenticator

| ID | Implementation | Automated tests |
|----|----------------|-----------------|
| FR-TOTP-01 | `security/totp.py::generate_totp`; `ui/pages/authenticator.py`; `ui/pages/items.py` inline panel | unit `test_totp.py::TestTotpVectors`; GUI `test_pages_ui.py::test_authenticator_empty_state_then_add_totp_and_copy`, `test_authenticator_includes_login_totp_and_clears_on_lock` |
| FR-TOTP-02 | `security/totp.py` (Base32, `decode_qr_image` via Qt `QImageReader`/`QImage` + zxing-cpp, `otpauth://totp/` validation); `ui/pages/editor.py::parse_totp_qr` | unit `test_totp.py::TestEncoding`, `TestTotpConfig`, `TestOtpauthUri`, `TestQr`; GUI `test_editor_dialog_creates_login_with_totp_tags_and_custom_fields` |
| FR-TOTP-03 | `services/vault.py::totp_entries`; `ui/pages/authenticator.py`; guarded copy | integration `TestSearchAndFilters.test_totp_entries`; GUI `test_authenticator_includes_login_totp_and_clears_on_lock`, `test_authenticator_empty_state_then_add_totp_and_copy` |
| FR-TOTP-04 | `TotpConfig` stored inside encrypted `VaultRecord` (`models/vault.py`, `services/vault.py`) | unit `TestVaultRecord`; integration `TestRecordCrud`; code inspection (no separate TOTP table) |
| FR-TOTP-05 | `security/totp.py::render_otpauth_svg`; `ui/pages/items.py::_totp_panel(with_qr=True)` | unit `TestQr.test_svg_render_contains_svg`; GUI `test_authenticator_includes_login_totp_and_clears_on_lock` (items detail rendering is exercised in records UI tests) |

### 2.6 Attachments

| ID | Implementation | Automated tests |
|----|----------------|-----------------|
| FR-ATT-01 | `services/attachments.py::AttachmentStore.encrypt_file`; `core/constants.py` (`MAX_ATTACHMENT_BYTES`, `ATTACHMENT_HEADER_SIZE`); `services/vault.py::add_attachment` | integration `test_vault_operations.py::TestAttachments` (`test_add_export_delete_attachment`, `test_invalid_attachment_inputs`, `test_oversized_attachment_rejected`); GUI `test_items_page_attachment_add_export_and_delete` |
| FR-ATT-02 | `services/attachments.py` chunked AES-256-GCM, nonce/AAD, truncation checks | integration `TestAttachments.test_empty_and_chunked_attachments_round_trip`, `test_attachment_header_validation`, `test_attachment_store_rejects_wrong_id` |
| FR-ATT-03 | `services/attachments.py::export_file` (sibling `.part` temp + replace); items page export | integration `TestAttachments.test_add_export_delete_attachment`; GUI `test_items_page_attachment_add_export_and_delete`, `test_items_page_cancel_attachment_pickers_do_nothing` |
| FR-ATT-04 | `services/vault.py::delete_attachment`, `delete_record`; `services/attachments.py::remove_file` | integration `TestAttachments.test_add_export_delete_attachment`, `test_delete_record_removes_attachment_files` (orphan files are ignored by design; no automatic orphan cleanup exists) |
| FR-ATT-05 | `models/vault.py::sanitize_export_filename`, `AttachmentInfo` validators; `services/attachments.py` path checks | unit `test_models_and_export.py::TestSanitizeFilename`, `test_attachments.py` (header codec/limits, streaming round-trip/export, tamper/truncation/context errors, source-changed rollback, rotation, copy/remove); integration `TestAttachments`; `test_backup_restore.py::TestArchiveValidation.test_path_traversal_and_symlink_entries_rejected` |

### 2.7 Backup, restore, import, and export

| ID | Implementation | Automated tests |
|----|----------------|-----------------|
| FR-BAK-01 | `services/backup.py::create_manual_backup`, archive/manifest helpers | integration `test_backup_restore.py::TestManualBackup.test_create_and_verify_manual_backup`; GUI `test_settings_backup_ui.py::test_create_backup_dialog_validates_and_creates_cnbak` |
| FR-BAK-02 | `security/strength.py::ensure_backup_passphrase`; `ui/dialogs.py::CreateBackupDialog` | unit `TestStrengthAndPolicy.test_backup_passphrase_policy`; integration `TestManualBackup.test_passphrase_policy_and_confirm`; GUI `test_create_backup_dialog_validates_and_creates_cnbak` |
| FR-BAK-03 | `services/backup.py::validate_and_extract_archive`, `inspect_backup`, header/limit checks | integration `TestManualBackup.test_wrong_or_empty_passphrase_fails_cleanly`, `test_tampered_backup_fails_authentication`, `test_malicious_kdf_header_parameters_rejected_before_derivation`, `TestArchiveValidation`; GUI `test_settings_backup_ui.py::test_settings_verify_backup_shows_info_dialog` |
| FR-BAK-04 | `services/backup.py::restore_backup`, journal/safety helpers, `recover_interrupted_restore`; `ui/dialogs.py::RestoreConfirmDialog` | integration `TestRestore`, `TestInterruptedRestoreRecovery`; GUI `test_locked_restore_from_manual_backup_replaces_vault_and_requires_unlock`, `test_locked_restore_can_be_cancelled_at_each_step` |
| FR-BAK-05 | `services/backup.py::maybe_create_auto_snapshot`, `create_snapshot_now`, rotation; `services/controller.py::lock`; `ui/shell.py::_maybe_snapshot_async`; `ui/pages/settings.py` | integration `TestAutoSnapshots`; GUI `test_settings_backup_ui.py::test_settings_backup_tab_snapshot_now_and_folder_choice` |
| FR-BAK-06 | `services/backup.py` (`.cnauto` ZIP + manifest, no extra passphrase); UI copy in `ui/pages/settings.py` | integration `TestAutoSnapshots.test_snapshot_creation_due_check_and_rotation`, `TestRestore.test_restore_auto_snapshot`; GUI `test_settings_tabs_navigation_and_defaults` |
| FR-BAK-07 | `services/import_export.py`; `services/controller.py::export_logins_csv`, `export_vault_json`; `ui/dialogs.py::ExportDialog` | unit `test_models_and_export.py::TestExport`; integration `TestBreachAndExport.test_import_and_warned_exports`, `test_import_into_locked_controller_fails`; GUI `test_export_dialog_csv_and_json_with_warnings_and_wrong_password` |
| FR-BAK-08 | `services/import_export.py` (`MAX_CSV_BYTES`, `MAX_CSV_ROWS`, header allowlist, bounded rows); `services/controller.py::import_logins_csv` | unit `TestImportCsv`; integration `test_import_and_warned_exports`; GUI `test_settings_import_csv_creates_encrypted_logins` |

### 2.8 Settings and desktop integration

| ID | Implementation | Automated tests |
|----|----------------|-----------------|
| FR-SET-01 | `ui/themes.py`; `services/settings.py::AppPreferences`; `ui/pages/settings.py` General tab; `main.py` | integration `TestSettingsAndPrefs.test_app_preferences`; GUI `test_settings_general_theme_rebuild_and_preferences`, `test_main_starts_event_loop_shows_window_and_releases_lock` |
| FR-SET-02 | `models/settings.py::VaultSettings`; `services/settings.py::SettingsService`; `ui/pages/settings.py` Security/Backup tabs; `ui/shell.py` timers | integration `TestSettingsAndPrefs.test_update_settings_persists_encrypted`, `test_invalid_setting_raises_format_error`; unit `test_models_and_export.py::TestVaultSettings`; GUI `test_settings_security_tab_saves_and_refreshes_shell`, `test_settings_backup_tab_snapshot_now_and_folder_choice` |
| FR-SET-03 | `platform/autostart.py`; `services/controller.py::set_autostart`; `ui/pages/settings.py` switches; `AppPreferences` | unit `test_platform_layer.py` (fake `winreg` HKCU Run round-trip/errors, XDG `.desktop` round-trip/percent escaping/failure, disabled autostart no-op); integration `TestSettingsAndPrefs.test_app_preferences`; GUI `test_settings_general_theme_rebuild_and_preferences` (real OS login-time autostart is not exercised) |
| FR-SET-04 | `ui/app.py` (`QSystemTrayIcon`, menu Open/Lock/Quit, close-to-tray behavior) | GUI `test_main.py::test_main_minimized_flag_without_vault_still_shows_window`, `test_shell_navigation.py::test_closing_window_shuts_down_controller`, `test_start_minimized_without_tray_stays_visible` (GUI tests disable the tray with `enable_tray=False`; real tray menus are not automated) |
| FR-SET-05 | `ui/pages/settings.py::_build_about_tab` | GUI `test_settings_tabs_navigation_and_defaults` |
| FR-SET-06 | `platform/single_instance.py::SingleInstanceLock`; `main.py` | GUI `test_main.py::test_main_refuses_second_instance_and_keeps_first_lock`, `test_main_starts_event_loop_shows_window_and_releases_lock` |

## 3. Non-Functional Requirements

| ID | Implementation / evidence | Automated tests |
|----|---------------------------|-----------------|
| NFR-01 | Python 3.12+ (`pyproject.toml`, `mypy` strict-ish settings with typed public functions); modular `src/ciphernest/` packages | mypy gate on `src/ciphernest`; import layering in `docs/ARCHITECTURE.md` |
| NFR-02 | No telemetry/update/network calls except opt-in `services/breach.py`; bundled assets | unit `TestBreachChecker`; `tests/security/test_offline_defaults.py` (blocks sockets/DNS/urllib and runs a full local vault/settings/backup/install lifecycle with zero network attempts; audits the opt-in HIBP request and blocks raw sockets); GUI breach tests with fakes |
| NFR-03 | Windows and Linux code paths in `platform/`; no admin requirement (Inno `PrivilegesRequired=lowest`) | GUI/integration suites on the Windows host; `tests/unit/test_platform_layer.py` exercises Windows/Linux autostart, native session filter, D-Bus signals, and Qt clipboard through fakes; real Linux runtime/build/packaging remains unverified on this host |
| NFR-04 | `security/kdf.py::current_kdf_config` (256 MiB, t=3, p=1; measured ~0.70 s on build host); `TaskRunner` work in `ui/auth.py`, dialogs, settings | unit `TestKdf.test_current_config_matches_documented_production_parameters`; `tests/unit/test_worker.py` verifies real `QThreadPool` execution off the UI thread with callbacks delivered on the UI thread (GUI tests themselves use `synchronous_runner=True`) |
| NFR-05 | `services/vault.py` decrypt-once cache + in-memory filtering | integration `TestSearchAndFilters`; **no 5,000-record performance benchmark exists** |
| NFR-06 | `database/migrations.py`; `database/database.py::_apply_migrations`; `DatabaseVersionError` | `tests/unit/test_database_lifecycle.py` covers migration application, rollback on failure, inconsistent history rejection, newer-schema rejection, PRAGMAs, transaction/rollback errors, integrity check, backup/checkpoint modes, and corruption handling |
| NFR-07 | SQLite WAL/`synchronous=FULL`, `Database.transaction`; atomic temp-file replacement in attachments/backups/exports; startup `PRAGMA integrity_check` | integration `TestAttachments`, `TestRestore`, `TestInterruptedRestoreRecovery`; unit `TestExport.test_exports_written_atomically`, `test_database_lifecycle.py`, `test_attachments.py` (streaming temp + fsync + atomic replace, source-changed rollback) |
| NFR-08 | `secrets` usage in `security/`, `services/`; safe error messages; log call sites; `.part`/`.tmp-` sibling temp files | unit `TestPasswordGenerator`, `TestRecoveryKey`, `TestKdf`, `TestAead`, `test_logging_permissions.py`; `tests/security/test_no_plaintext_leaks.py` scans the full data dir, logs, manual `.cnbak`, and auto `.cnauto` ZIP members for plaintext markers/passwords/recovery keys across all record types, attachments, settings, rotation, exports, and failed unlock; plus integration attachment/restore/export tests |
| NFR-09 | Accessible names/tooltips/focus handling in `ui/`; tokens in `ui/themes.py` | GUI navigation/editor/settings tests; no automated contrast/DPI accessibility audit |
| NFR-10 | `pyproject.toml` tool config; CI `quality` + `audit` jobs; `fail_under = 80` coverage gate | local runs of Ruff, mypy, Bandit, pip-audit, pytest with branch coverage gate reported in `PROJECT_STATUS.md`; workflows passed `actionlint`/YAML parsing and ran on GitHub: CI `52328743461` (Windows + Ubuntu quality, dependency audit, Windows bundle smoke all green), CI `52333685835` (tagged commit), and release `52333749432` (Windows installer + Linux bundle/AppImage and publishing) |

## 4. Security Requirements

Each `SEC-*` row below refers to the numbered security requirements in `REQUIREMENTS.md` §3.

| ID | Implementation | Automated tests / verification |
|----|----------------|-------------------------------|
| SEC-01 | `security/aead.py` (AESGCM, 12-byte random nonces, no nonce reuse per key via fresh nonces and per-attachment keys) | unit `test_security_primitives.py::TestAead`; Hypothesis `tests/security/test_crypto_properties.py` (AEAD round-trip, every-byte tamper, wrong AAD/key, canonical JSON, HKDF); integration attachment/backup/record tests |
| SEC-02 | `security/kdf.py` (`KdfConfig`, `current_kdf_config`, JSON validation); `services/auth.py::_upgrade_wrapper` | unit `TestKdf` (6 tests including range rejection); Hypothesis KDF-parameter/config validation; integration `TestKdfUpgrade.test_successful_unlock_upgrades_old_wrapper_parameters`; `TestManualBackup.test_malicious_kdf_header_parameters_rejected_before_derivation` |
| SEC-03 | `security/keys.py` (VEK/DEK generation via `secrets.token_bytes`; HKDF only for subkeys) | unit `TestKeyHierarchy`; code review |
| SEC-04 | `security/recovery.py`; `services/auth.py` (`recovery` wrapper) | unit `TestRecoveryKey`; integration unlock/reset/regenerate tests |
| SEC-05 | AAD builders in `security/keys.py`, `services/attachments.py`, `services/backup.py`, `services/vault.py` | unit `TestAead`, `TestKeyHierarchy`; integration `TestArchiveValidation`, `TestManualBackup.test_tampered_backup_fails_authentication` |
| SEC-06 | Pydantic validators in `models/`; size bounds before decrypt/parse in `services/` | unit `TestVaultRecord`, `TestTotpConfig`, `TestVaultSettings`, `TestImportCsv`; integration `test_parse_manifest_rejects_*`, `TestAttachments.test_invalid_attachment_inputs` |
| SEC-07 | `core/errors.py`; `ui/worker.py::error_message`; fixed messages in services | integration `test_unlock_failure_records_event_without_secret`, `TestManualBackup.test_wrong_or_empty_passphrase_fails_cleanly`; GUI `test_security_center_breach_check_network_error_is_shown_safely` |
| SEC-08 | `services/clipboard.py::ClipboardManager` | unit `TestClipboardManager` (6 tests); GUI `test_shell_navigation.py::test_clipboard_does_not_clear_if_user_copied_something_else` |
| SEC-09 | `services/controller.py::require_session`; `VaultLockedError` paths in services; `KeyManager.lock`/zeroize helper | unit `TestKeyHierarchy.test_key_manager_derives_purpose_keys_and_locks`; integration `TestBreachAndExport.test_import_into_locked_controller_fails`; GUI `test_manual_lock_clears_ui_state_clipboard_and_reveals` |
| SEC-10 | Zip member allowlists and manual streaming extraction in `services/backup.py`; no `extractall` | integration `TestArchiveValidation` (`test_extra_member_rejected`, `test_path_traversal_and_symlink_entries_rejected`, `test_tampered_db_member_fails_hash`) |
| SEC-11 | `services/import_export.py`; auth re-checks in `services/auth.py::verify_password`; `services/breach.py` opt-in | unit `TestImportCsv`, `TestExport`, `TestBreachChecker`; integration `TestBreachAndExport`; GUI `test_export_dialog_csv_and_json_with_warnings_and_wrong_password`, breach-check tests |
| SEC-12 | `tests/security/test_no_plaintext_leaks.py`: E2E scan of raw data-dir files/logs, manual `.cnbak` raw bytes, and auto `.cnauto` ZIP members for UTF-8/UTF-16LE markers, passwords, backup passphrase, and recovery-key variants; plus GUI attachment/manual-backup marker assertions and credential/tamper tests | `tests/security/`, `tests/gui/test_records_ui.py`, `tests/gui/test_settings_backup_ui.py`; Git history `.gitignore` excludes vault/backup/attachment/export/log patterns |

## 5. Platform, Performance, Accessibility, Offline, and Privacy Requirements

These rows map the requirements in `REQUIREMENTS.md` §4–§8.

| Area | Implementation | Tests / verification status |
|------|----------------|-----------------------------|
| Data dirs (Win/Linux) | `platform/paths.py::AppPaths.resolve` (`CIPHERNEST_DATA_DIR` override, `platformdirs`) | unit `test_platform_layer.py` (override/layout) and `test_database_lifecycle.py`; every integration/GUI test uses a temp data dir via `CIPHERNEST_DATA_DIR`/`AppPaths` |
| Windows packaging | `packaging/windows/CipherNest.spec`, `installer.iss`, `version_info.txt`, `docs/WINDOWS_BUILD.md` | Local: PyInstaller bundle built/smoke-tested; Inno Setup 6.7.4 compiled installer, silent per-user install/`--version`/GUI/uninstall smoke-tested; portable zip created, extracted, and smoke-tested on the dev host. GitHub: CI bundle smoke passed (`52328743461`, `52333685835`); release run `52333749432` built and published installer (35,946,570 bytes, `e69b96b9…c6082`), portable zip (53,866,568 bytes, `260a969d…8978f`), and checksums; downloaded assets were hash-verified and `--version`/portable GUI/silent install-uninstall smoke-tested. All artifacts unsigned (`NotSigned`) |
| Linux packaging | `packaging/linux/CipherNest.spec`, `build_appimage.sh`, `build_flatpak.sh`, desktop/metainfo, Flatpak manifest, `docs/LINUX_BUILD.md` | Release run `52333749432` on `ubuntu-22.04` built the PyInstaller bundle, AppImage (80,992,760 bytes, `ea436131…5d8533`), and tarball (87,859,682 bytes, `9f855396…a77411f`) and passed a headless frozen `--version` smoke test; assets published and checksum-verified on download. **Not run on a real Linux desktop**; Flatpak not built. Shell scripts pass `shellcheck` and `build_appimage.sh` passes `bash -n` locally |
| Windows session lock/suspend | `platform/session_monitor.py` (WTS native filter + power broadcast) | unit `test_platform_layer.py` maps `WM_WTSSESSION_CHANGE`/`WM_POWERBROADCAST` via the real native filter (including the null-pointer guard) and covers register/unregister/idempotence/non-fatal failure with fakes; GUI hook handling uses simulated events; real OS notification delivery not automated |
| Linux session lock/suspend | `platform/session_monitor.py` (QtDBus ScreenSaver/logind) | unit `test_platform_layer.py` exercises D-Bus signal wiring/disconnect/missing-bus through a fake bus; **real Linux D-Bus behavior unverified on the Windows dev host**; best-effort by design |
| Autostart | `platform/autostart.py` (HKCU Run; XDG autostart) | unit `test_platform_layer.py` covers Windows registry and XDG desktop-file round-trip/error paths with fakes; settings toggle/preferences tested; real OS login-time autostart not exercised |
| File permissions | `platform/permissions.py` (best-effort `0700`/`0600` via `os.chmod`; no Windows ACL hardening) | unit `test_logging_permissions.py` covers private dir/file creation, idempotence, and suppressed chmod errors; real enforcement on Windows is inherited ACLs and is documented as best-effort |
| Performance / KDF | `security/kdf.py`; `TaskRunner` in `ui/worker.py` | unit KDF parameter test; `test_worker.py` exercises real threaded `TaskRunner`; no automated latency benchmark in the suite |
| Accessibility | `ui/` accessible names, focus handling, text+color cues, token contrast in `ui/themes.py` | GUI tests interact via widgets/shortcuts; no automated contrast/scaling audit |
| Offline operation | only `services/breach.py` imports network modules; all assets bundled; breach disabled by default | `tests/security/test_offline_defaults.py` (socket/DNS/urllib blocked across full local lifecycle; opt-in request audit; raw sockets blocked in controller path); unit breach tests; GUI breach-off test |
| Privacy | no telemetry/accounts; safe log calls (`utils/logging.py`); `security_events` event names/counts; local paths only; `.gitignore` vault/backup/export patterns | `tests/security/test_no_plaintext_leaks.py` scans logs/data/backups; `test_logging_permissions.py`; unit/integration/GUI secret-handling tests |

## 6. Verification Gaps (Tracked Honestly)

- Windows PyInstaller bundle, Inno Setup installer, and portable zip were built and smoke-tested on
  the Windows development host, and rebuilt/published by GitHub release run `52333749432`; the
  downloaded Windows release assets were re-verified and smoke-tested on Windows 11. Linux
  PyInstaller bundle/AppImage/tarball were built by the same release run on `ubuntu-22.04` and
  passed a headless frozen `--version` smoke test, but no real Linux desktop run exists. **Flatpak
  remains unbuilt and is not wired into CI.** The GitHub-hosted CI/release workflow runs themselves
  are verified (runs `52328743461`, `52333685835`, `52333749432`; see `PROJECT_STATUS.md` §4.6).
- Automated real-OS verification gaps remain: real tray/menu interaction, real login-time autostart
  registration, real OS session-lock/suspend delivery (Windows native filter mapping and Linux
  D-Bus wiring are unit-tested with fakes; GUI hook handling uses simulated events), real Windows
  ACL enforcement, contrast/DPI accessibility audits, clean-VM/other-machine install verification,
  and a 5,000-record performance benchmark. Linux GUI/tray/D-Bus/XDG-autostart/scaling behavior on
  a real desktop is also unverified.
- GUI tests run inline via `synchronous_runner=True`; `TaskRunner`'s threaded path is tested
  separately in `tests/unit/test_worker.py` but not end-to-end through every GUI dialog.
- An early CI run caught a Windows-only `ctypes.wintypes` test import and cross-platform
  `ctypes.windll` mypy lookup (fixed in `c0abc16`/`f7e90e5`); another caught raster PNG/ICO
  differences from `generate_assets.py` on the GitHub Windows runner (CI now checks deterministic
  SVG/text outputs only, `403814c`); the first release attempt failed on `PYTHON=python` in
  `build_appimage.sh` (fixed in `38e4348`). No local shell execution of the AppImage build was
  possible on Windows beyond syntax/`shellcheck`; the GitHub runner result is the runtime evidence.
- Artifacts are unsigned (no code-signing certificate; `Get-AuthenticodeSignature` reports
  `NotSigned`), live HIBP was not called in automated tests (one manual live probe recorded in
  `PROJECT_STATUS.md`), and no independent third-party security audit or reproducible-build
  attestation exists.

See [PROJECT_STATUS.md](PROJECT_STATUS.md) for the commands that were actually run and their
results.
