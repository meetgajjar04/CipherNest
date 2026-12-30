# CipherNest — UI/UX Specification

Status: describes the implemented 1.0.1 PySide6 interface (`src/ciphernest/ui/`). Where this document
and the code differ, the code is authoritative; screenshots in [`screenshots/`](screenshots/) are
renders of the real application.

## 1. Design Direction

CipherNest should feel like a calm, premium security product — not an admin dashboard. The visual
language uses deep ink/navy surfaces, a restrained teal accent, warm amber for caution, generous
spacing, rounded cards, high-contrast typography, and a signature "nest" mark (concentric protective
arcs around a keyhole) rendered in teal.

- **Mood:** private, precise, trustworthy, modern.
- **Density:** comfortable; primary actions obvious; advanced controls grouped inside Settings tabs.
- **Focus:** one primary task per screen. Auth screens are focused and uncluttered; the unlocked app
  is organized around search, items, and security posture.
- **Honesty:** security copy is plain and accurate (e.g., "Offline by default", automatic snapshots
  have no separate passphrase, throttling is in-memory only).

## 2. Design Tokens

| Token | Dark | Light |
|-------|------|-------|
| Window background | `#070D18` | `#F3F6FA` |
| Content background | `#0B1322` | `#F7F9FC` |
| Surface / card | `#101B2F` | `#FFFFFF` |
| Elevated surface | `#152238` | `#FFFFFF` |
| Sidebar | gradient `#081321` → `#0B1B2B` | gradient `#0B2427` → `#0E3034` |
| Border | `#20314B` | `#DCE4EE` |
| Text primary | `#EAF1FB` | `#0F1B2D` |
| Text secondary | `#B7C4D9` | `#475569` |
| Text muted | `#8193AD` | `#64748B` |
| Accent (teal) | `#2DD4BF` | `#0F766E` |
| Accent hover | `#5EEAD4` | `#115E59` |
| On accent | `#052E2B` | `#FFFFFF` |
| Soft accent background | `#0E2F33` | `#E6F4F2` |
| Success | `#34D399` | `#047857` |
| Warning | `#FBBF24` | `#B45309` |
| Danger | `#F87171` | `#DC2626` |
| Input background | `#0B1628` | `#FFFFFF` |
| Selection | `#134E4A` | `#CCFBF1` |

Typography: system UI stack selected at startup (`Segoe UI Variable Text`, `Segoe UI`, `Inter`,
`Ubuntu`, `Noto Sans`, `DejaVu Sans`). Base 10 pt (~13–14 px); page title 24–26 px semibold; card
headings 13–15 px semibold; captions 11–12 px. Monospace stack (`Cascadia Mono`, `Consolas`,
`JetBrains Mono`, `DejaVu Sans Mono`) for passwords, TOTP codes, recovery key, and generated output.
Corner radii: cards 16 px, inputs/buttons 10 px, chips 12–14 px (fixed pill radii; oversized
`999px` values are avoided because Qt renders them as square corners), toasts 18 px, dialogs 18 px.
Spacing grid 4/8/12/16/24. Themes are defined in `ui/themes.py` (dark, light, and system-resolved
dark/light); QSS is applied application-wide. QSS styles native `QCheckBox` indicators and
`QComboBox`/`QSpinBox` arrow subcontrols with packaged SVG glyphs in
`src/ciphernest/assets/widgets/` (dark and light variants) so those controls stay visible under
both themes. Unlocked pages keep 28 px outer side margins, with 8 px inner right padding inside
scroll areas so content clears the 10 px scrollbar and aligns with the top bar.

## 3. Window and Navigation

- Minimum window 1120×720; default 1320×840; resizable; layouts use stretch/scroll to support display
  scaling 100–200%. The window title is "CipherNest".
- **Auth state:** `AuthScreen` stacks the pages below on a deep gradient background with the brand
  panel (logo, name, tagline, three short trust statements, "Local-first · No accounts · No tracking")
  beside a rounded card. No vault UI or navigation is reachable until unlock.
- **Unlocked state:** `UnlockedShell` with a fixed 248 px sidebar + flexible main area.
  - Sidebar: brand mark/name and navigation buttons with line icons: `Overview`, `All Items`,
    `Favorites`, `Logins`, `Secure Notes`, `Authenticator`, `Security Center`, `Generator`,
    `Settings`. The selected item gets a soft teal pill and brighter icon. Bottom: "Vault unlocked"
    indicator with green dot and a `Lock vault` button (`Ctrl+L`).
  - Top bar (main area): page title/subtitle, global search field (placeholder
    `Search items.  (Ctrl+K)`), and a compact lock icon button. The search field is always visible;
    typing into it while on another page switches to All Items and filters that list. Clearing the
    field from another page does not navigate.
- **Toasts:** bottom-right pill messages for non-secret outcomes ("Encrypted backup created…",
  "Security settings saved.", etc.), auto-dismissing.

## 4. Screens

### 4.1 Welcome (first run)

- Brand panel heading "Your passwords, in your hands." with local-encryption copy.
- Card: "Welcome to CipherNest", a short body explaining the vault lives only on this computer,
  primary button `Create your vault` → setup step 1, and a `Restore from backup…` link.
- When a vault already exists, startup shows the Unlock page directly (or the damaged-vault page if
  vault files are incomplete). Restore is also offered from the unlock, recovery, and damaged-vault
  pages. The Welcome/create page is only reachable while no vault exists.

### 4.2 First-time setup (steps 1–2)

- Step indicator chips "1 Password" → "2 Recovery key"; pills keep a compact fixed size so the active
  step renders as a rounded capsule.
- Step 1 "Create your master password": Master password and Confirm password fields (masked,
  reveal toggle), live `StrengthMeter` (zxcvbn label/feedback), policy hint ("At least 12
  characters…"), inline error text, `Back` and `Continue`. `Continue` validates locally with
  `master_password_error()` (12–1024 characters, zxcvbn score ≥ 3, confirmation match) before
  advancing; cryptographic provisioning happens only on the final step.
- Step 2 "Save your recovery key": explanation that it is the only way to recover a forgotten
  password; the key is shown once in a monospaced, selectable card (13 groups of 4); `Copy key`
  button (guarded clipboard) with the note that copied secrets clear automatically; checkbox
  "I have saved my recovery key somewhere safe" gates **Create vault**; `Back` returns to step 1.
  No "download as file" option is offered in 1.0. Closing during setup creates no vault.
- On success the controller emits `vault_created` and the shell opens unlocked.

### 4.3 Unlock, recovery, reset, and damaged vault

- Password page: lock mark, "Welcome back", masked "Master password" field with reveal toggle,
  `Unlock` primary button, links `Use recovery key instead` and `Restore from backup…`, and a muted
  note that failed attempts are delayed in this window only while the vault file itself is protected
  by Argon2id. While busy the button is disabled and reads "Unlocking." (KDF runs through
  `TaskRunner`, off the UI thread).
- Recovery page: "Use your recovery key", instructions that spaces/dashes/case are ignored, masked
  "Recovery key" field, `Unlock with recovery key`, link
  `Forgot password? Reset it with recovery key`, and `Use master password instead`.
- Reset page: "Reset master password" with recovery key, new master password, confirmation,
  strength meter, `Back`, and `Reset & unlock` (busy "Resetting."). Local validation uses
  `master_password_error()`.
- Damaged vault page: "Vault needs attention" with `Restore from backup…` when vault data exists but
  is incomplete or fails integrity checks.
- Errors: a wrong password or recovery key shows the generic "Incorrect master password or damaged
  vault." / recovery equivalent. A `ThrottleError` shows its message ("Too many attempts. Try again
  in N second(s)."). There is no countdown timer or auto-resubmit; the field is focused/selected so
  the user can retry after the wait. Errors never include cryptographic detail.

### 4.4 Overview

- Top bar title "Overview", subtitle "Your vault at a glance".
- Security score card (`SECURITY SCORE`, rating label, short summary, `Review security` button).
- Stats: Total items, Logins, Favorites, Attachments. Quick actions: `New item`, `Generator`,
  `Security Center`, `Back up now`.
- "Needs attention" card with counts for weak, reused, passwords older than 180 days, and duplicate
  logins, plus `Review in Security Center`.
- "Recently updated" card (latest records; `View all`); selecting one opens it in All Items. Empty
  state invites adding the first item.

### 4.5 All Items / Favorites / Logins / Secure Notes / Attachments (shared `ItemsPage`)

- Left panel (~340–410 px): title + count and `New item` button. Type filter chips appear for All
  Items and Favorites only: `All`, `Logins`, `Cards`, `Identities`, `Notes`, `Auth`, `Custom`
  (`Auth` matches authenticator items and logins that carry a TOTP configuration). Attachments scope
  lists attachment rows (filename, parent title, size).
- List rows show type icon, title, non-secret subtitle (username, URL host, cardholder,
  issuer/account, or "Secure note"), favorite star, and tags. Long titles, subtitles, and tag lines
  ellipsize with `…` instead of hard-clipping; the full text remains available in tooltips. Empty
  states cover no items, no search results, no favorites, and no attachments.
- Right detail panel:
  - No selection: empty state ("Select an item…" / attachment hint).
  - Record header: compact left-aligned type badge pill (not a full-width bar), selectable title,
    favorite toggle (`Add to favorites` / `Remove from favorites`), `Edit item`, and `Delete item`
    icon buttons.
  - Field rows show a label, value, and copy icon for non-secret values. Concealed rows (login
    password, card number, CVV, ID number, TOTP secret, concealed custom fields) show 12 bullet
    characters by default with `Reveal`/`Hide` and a copy icon that uses the guarded clipboard.
    Revealed values are cleared when the selection changes, the page is left, the vault locks, or
    `Esc` is pressed.
  - Login: username, password (monospaced), website row, TOTP panel when configured, notes, tags,
    custom fields, attachments, timestamps.
  - Website row: shows the URL with a copy icon and "Open website in browser", enabled only for
    `http://`/`https://` targets (a scheme-less host is treated as `https://`); clicking opens the
    default browser directly via `QDesktopServices` without a confirmation prompt.
  - Card: cardholder, masked card number, expiry, masked CVV.
  - Identity: full name, email, phone, address, date of birth, masked ID number.
  - Secure note: body in a wrapped read-only card plus `Copy note`; empty state text when blank.
  - TOTP: issuer, account, masked secret key, parameters, QR image (rendered locally as SVG via
    `qrcode`), current code, progress bar, remaining seconds, `Copy code`.
  - Custom: notes, custom fields, attachments.
  - Attachments section (except in Attachments scope): header with count, `Add file`, per-file rows
    with sanitized filename, size, `Export`, and `Delete` (confirmation). In Attachments scope, the
    detail panel offers `Open parent item`, `Export.`, and `Delete`, and explains that exporting
    writes a plaintext copy to a user-chosen destination.
- `New item`/Edit open `RecordEditorDialog`. Deleting an item asks for confirmation and removes its
  attachments.

### 4.6 Record editor dialog

- Titles "New item" / "Edit item". Type selector (new records only): Login, Secure note, Payment
  card, Identity, Authenticator (TOTP), Custom. Changing type shows the relevant section.
- Common: title (required), tags (comma-separated), favorite checkbox, custom fields editor
  (label/value/concealed/add/remove), notes (except the secure-note body role).
- Login: username, password (`PasswordField` with reveal and a `Generate` button that opens the
  compact "Generate password" dialog — length slider, character-class checkboxes, `Regenerate`,
  inserts on accept), website URL, optional TOTP group (checkbox "This login has an authenticator
  code (TOTP)" plus issuer, account, Base32 secret, algorithm, digits, period, `Scan QR image`).
- Secure note: large body text area with placeholder "Write your secure note here.".
- Card: cardholder, number, expiry, CVV (concealed/reveal).
- Identity: full name, email, phone, address, date of birth, ID number.
- TOTP: issuer, account, secret, algorithm, digits, period, and `Scan QR image`
  ("Reads an otpauth://totp/ QR image locally."). Scanning fills fields from an accepted
  `otpauth://totp/` URI (PNG/JPEG/BMP/WebP decoded by Qt + zxing-cpp); errors are inline and safe.
- Validation errors are inline; the dialog is scrollable and keyboard friendly; Save is disabled
  while submitting; Cancel closes without changes (with unsaved-changes handling as implemented).

### 4.7 Authenticator

- Header "Authenticator" with description and `Add TOTP`.
- Card per TOTP source (authenticator items and logins with a TOTP configuration): title/issuer and
  account, card badge, large monospaced grouped code (e.g., `123 456`), remaining-seconds text,
  `Copy`, and `Open item`.
- Codes refresh every second (250 ms detail timer in items; 250 ms card timer here). Invalid or
  missing secrets show "Unavailable" with "Check this item's authenticator secret.".
- Empty state explains adding TOTP or including one on a login.

### 4.8 Security Center

- Header "Security Center" with `Recheck` and "Last checked locally: <time>".
- Local audit card: `SECURITY SCORE`, rating, summary, counts for weak, reused, passwords older than
  180 days, and duplicate logins. Results come from the local `security_audit` analysis (zxcvbn score
  < 3, repeated password among logins, age since `password_changed_at`, same site+username).
- "Recommendations" card ordered by impact, each with a `Review N item(s)` button.
- "Issues" card with category filter chips (`All (N)` plus categories) and per-issue `Review`
  buttons that open the affected item.
- "Data breach check" card:
  - Off (default): text "Breach checking is off. CipherNest never contacts the network unless you
    enable this." plus explanation of the HIBP k-anonymity Range API and an `Enable breach check`
    button that opens a confirmation dialog.
  - On: text that CipherNest contacts Have I Been Pwned only when the button is pressed and only
    5-character SHA-1 prefixes are sent; `Check for breaches` button (busy "Checking…" and
    "Checking passwords privately…") and `Turn off` link.
  - Errors appear as a warning banner with the message plus "No passwords or full hashes were
    sent."; no matches shows a success banner with checked count and prefix requests; matches list
    each item with "Seen N times in known breaches." and `Review item`. A caption repeats that
    results stay in memory only and are cleared on recheck, leaving the page, or lock.

### 4.9 Generator

- Segmented mode buttons `Password` / `Passphrase`.
- Output card: "GENERATED SECRET" / "Shown only in this window", selectable wrapped monospaced
  output, estimated strength meter, entropy line ("~N bits of entropy from the generator…"),
  `Copy` (guarded clipboard), and `Regenerate`.
- Password options: length slider + numeric spin (8–128); checkboxes `Uppercase A-Z`,
  `Lowercase a-z`, `Numbers 0-9`, `Symbols`; `Exclude ambiguous characters` switch (`0 O 1 l I |`);
  `Custom characters` field (optional extra characters, max 64). Invalid combinations show an inline
  error.
- Passphrase options: words slider + spin (3–10); separator combo (`Hyphen  -`, `Dot  .`,
  `Underscore  _`, `Space`, `Custom` with a 1–3 character field); `Capitalize words` switch (on by
  default); `Include a number` switch (on by default, appends a random digit to one word).
- Changing options regenerates automatically. The EFF large wordlist (7,776 words) is bundled.

### 4.10 Settings

Header "Settings" with tabs: **General**, **Security**, **Backup & Restore**, **Import & Export**,
**About**.

- **General:** "Appearance" chips Dark / Light / System (apply immediately; stored in plaintext
  `app_settings`). "Window & startup": switches "Keep running in tray when window is closed" and
  "Start CipherNest when I sign in" (per-user autostart entry; starts minimized; unlock still
  required). "Data location" card shows the data directory and database path read-only.
- **Security:** "Locking & clipboard" card with Auto-lock after inactivity (1–120 minutes, default
  5), Clear copied secrets after (15–300 seconds, default 30; only clears if the clipboard still
  holds the copied secret), Lock when the OS session locks, Lock on sleep or suspend, and
  `Save security settings` (toast "Security settings saved."). "Credentials & encryption" card with
  `Change master password.`, `Regenerate recovery key.`, and `Rotate data encryption key.` buttons
  and copy explaining that password and recovery key wrap the same root key. "Recent security
  activity" card lists the latest events with friendly labels and local time, notes "Informational
  only; stored in the vault without secrets.", and states that failed-attempt throttling is
  in-memory only and does not replace Argon2id protection.
- **Backup & Restore:** "Automatic snapshots" card: "Create automatic snapshots" switch, snapshot
  interval (1–168 hours), keep newest snapshots (1–50), snapshot folder with `Choose folder.`,
  last automatic snapshot time, `Save snapshot settings`, and `Create snapshot now`; copy states
  snapshots have no separate passphrase and rely on vault credentials. "Manual encrypted backup"
  card: explanation of `.cnbak` with independent Argon2id + AES-256-GCM passphrase (not recoverable)
  and `Create encrypted backup.`. "Verify or restore" card: `Verify backup.` and
  `Restore from backup.` with explanation that restoring replaces the database and attachments, then
  asks for the backup's credentials; a note contrasts `.cnbak` with passphrase-less `.cnauto`.
  File picker filters `*.cnbak` and `*.cnauto`; `.cnbak` prompts for its backup passphrase; verify
  shows a metadata dialog; restore shows a replace confirmation, a non-cancellable busy dialog, locks
  the session, and after success leaves the user on the unlock page with the restored vault.
- **Import & Export:** "Import logins from CSV" card (`Import CSV.`; supports a standard CSV up to
  5 MiB / 5,000 rows; headers title/name, username/login, password, URL/website, notes, tags; result
  toast "Imported N login(s); skipped M row(s).", or a warning banner when nothing imported).
  "Export plaintext copies" card with an explicit unencrypted-copy warning, `Export logins as CSV.`
  and `Export vault as JSON.`; each opens `ExportDialog` with a re-authentication password field,
  destination chooser, `Export plaintext file` danger button, and a success warning toast. Exports
  never run automatically.
- **About:** brand mark, name, "Version 1.0.1 · MIT License", description, "BUILT WITH" stack
  (Python 3.12+, PySide6/Qt 6, SQLite with application-level AES-256-GCM, Argon2id, cryptography
  AES-GCM/HKDF, zxcvbn, EFF large wordlist, Qt image reader + zxing-cpp for local QR reading), data
  location, and a "Security limits" card summarizing at-rest protection only, no protection from a
  compromised OS while unlocked, best-effort Python memory clearing, unrecoverable lost credentials,
  plaintext copies, and the opt-in breach check.

## 5. Dialogs and Warnings

- Consistent modal style (`ui/dialogs.py`): title, body, right-aligned secondary then
  primary/danger action; destructive confirmations default focus to Cancel.
- **Change master password** (`ChangePasswordDialog`): current password, new password, confirm,
  strength meter; worker runs the change; success toast notes the new password.
- **Regenerate recovery key** (`RegenerateRecoveryDialog`): two steps — confirm with current master
  password, then show the new key once with acknowledgment checkbox
  "I have saved the new recovery key somewhere safe"; old key stops working immediately.
- **Rotate data encryption key** (`RotateKeyDialog`): explanation that items and attachments are
  re-encrypted while password/recovery key do not change, warning that rotation cannot be cancelled
  once started and the vault remains consistent if interrupted, current password field, busy/result
  text with counts.
- **Create encrypted backup** (`CreateBackupDialog`): backup passphrase + confirmation with strength
  meter, warning that it cannot be recovered and must differ from the master password; `Choose file
  & create.` opens a save dialog.
- **Verify backup:** backup passphrase prompt when needed, then `BackupInfoDialog` with format,
  creation time, versions, vault ID, passphrase-protected yes/no, and file checks integrity.
- **Restore:** passphrase prompt for `.cnbak`; `RestoreConfirmDialog` ("Replace vault from backup?")
  lists what is replaced, that the user will unlock with the backup's credentials afterwards, and
  the no-separate-passphrase note for `.cnauto`; non-cancellable busy dialog; failures show a safe
  generic message and the existing vault is kept.
- **Delete confirmations** name the item or attachment and note permanent removal (and attachment
  cascade).
- **Export** (`ExportDialog`): warning banner that the file is not encrypted, choice-specific
  explanation (CSV logins only vs JSON everything), master password re-authentication, destination
  chooser, danger-styled export button.
- **Breach check enable confirmation** (`ConfirmDialog`) explains HIBP contact conditions and that
  it can be turned off again.

## 6. Keyboard, Accessibility, and UX Rules

- Shortcuts: `Ctrl+K` focuses/selects the global search; `Ctrl+L` locks the vault (`manual`);
  `Ctrl+N` opens a new-item editor from any page (navigating to All Items if needed); `Esc` hides all
  revealed values in the current items page; standard Tab order; Enter activates default actions in
  dialogs and auth fields.
- Accessible names/tooltips on icon-only buttons, toggles, and custom widgets; `ToggleSwitch` is
  keyboard operable with a focus ring; `ScoreRing`/`StrengthMeter` expose text equivalents.
- Focus indicator: accent outline/border in QSS; visible keyboard focus is retained.
- Secrets: password/recovery/secret fields are masked by default; reveal requires explicit action;
  revealed values are cleared on selection change, navigation, lock, or `Esc`; no password appears in
  lists, titles, window title, logs, toasts, or error text.
- Loading: KDF, rotation, backup, restore, and export run through `TaskRunner` (single background
  worker; synchronous inline mode in tests) with busy labels and disabled actions.
- Touch/large text: layouts use layouts/scroll areas and word wrap; minimum window 1120×720.
- Destructive actions use danger styling and confirmation; default focus is Cancel.
- User-facing exceptions are rendered by `ui/worker.py::error_message()`: safe `CipherNestError`
  messages are shown verbatim; unexpected exceptions produce a generic
  "Something went wrong. Please try again." while only the exception type is logged.

## 7. Actual Screenshots

Rendered screenshots from the real application (captured by `scripts/capture_screenshots.py` with
demo data in an isolated temporary data directory) are stored in [`docs/screenshots/`](screenshots/)
and referenced in the README. They are not mockups.

| File | Screen |
|------|--------|
| `01-welcome.png` | Welcome / first run |
| `02-create-vault.png` | Setup step 1 — master password |
| `03-recovery-key.png` | Setup step 2 — recovery key |
| `04-overview.png` | Overview dashboard |
| `05-item-details.png` | All Items with a selected login |
| `06-item-editor.png` | Record editor dialog |
| `07-generator.png` | Generator |
| `08-authenticator.png` | Authenticator |
| `09-security-center.png` | Security Center |
| `10-settings-general.png` | Settings — General |
| `11-settings-security.png` | Settings — Security |
| `12-settings-backup.png` | Settings — Backup & Restore |
| `13-unlock.png` | Unlock |
