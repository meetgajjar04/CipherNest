"""Capture real CipherNest UI screenshots for the docs, using an isolated demo vault.

Usage (from the repository root)::

    python scripts/capture_screenshots.py

Every screenshot is grabbed from a live, themed ``ApplicationWindow`` running against a
throwaway data directory. All demo data is fabricated; the temporary vault and its demo
recovery key are deleted when the script exits. Nothing is read from or written to a real
user vault. Screenshots land in ``docs/screenshots/``.
"""

from __future__ import annotations

import contextlib
import datetime as dt
import os
import shutil
import sys
import tempfile
import uuid
from pathlib import Path
from typing import Any

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
if os.name == "nt":
    _windows_fonts = Path(os.environ.get("WINDIR", r"C:\Windows")) / "Fonts"
    if _windows_fonts.is_dir():
        os.environ.setdefault("QT_QPA_FONTDIR", str(_windows_fonts))

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from PySide6.QtTest import QTest  # noqa: E402
from PySide6.QtWidgets import QApplication  # noqa: E402

from ciphernest.models.vault import VaultRecord  # noqa: E402
from ciphernest.platform.paths import AppPaths  # noqa: E402
from ciphernest.security.kdf import KdfConfig  # noqa: E402
from ciphernest.services.controller import ApplicationController  # noqa: E402
from ciphernest.ui.app import ApplicationWindow  # noqa: E402
from ciphernest.ui.auth import _PAGE_SETUP_2  # noqa: E402
from ciphernest.ui.pages.editor import RecordEditorDialog  # noqa: E402
from ciphernest.ui.themes import apply_theme  # noqa: E402

OUTPUT_DIR = ROOT / "docs" / "screenshots"

DEMO_MASTER = "Cobalt!Harbor#72Lantern"
SHARED_PASSWORD = "Ridge!Cobalt#Lantern74"
TOTP_GITHUB = "JBSWY3DPEHPK3PXP"
TOTP_PROTON = "GEZDGNBVGY3TQOJQ"
TOTP_GITLAB = "JBSWY3DPEHPK3PXP"

WINDOW_SIZE = (1440, 900)


def _fast_kdf() -> KdfConfig:
    """Cheap KDF settings for a throwaway demo vault (never used for real vaults)."""
    return KdfConfig(memory_kib=8192, iterations=1, parallelism=1)


def _settle(milliseconds: int = 140) -> None:
    QTest.qWait(milliseconds)
    QApplication.processEvents()


def _capture(widget: Any, filename: str) -> None:
    _settle()
    pixmap = widget.grab()
    if pixmap.isNull():
        raise RuntimeError(f"Could not grab {filename}")
    destination = OUTPUT_DIR / filename
    if not pixmap.save(str(destination), "PNG"):
        raise RuntimeError(f"Could not save {destination}")
    print(f"wrote {destination.relative_to(ROOT)} ({pixmap.width()}x{pixmap.height()})")


def _record(record_type: str, title: str, *, minutes_ago: int, **extra: Any) -> VaultRecord:
    now = dt.datetime.now(dt.UTC)
    updated = now - dt.timedelta(minutes=minutes_ago)
    data: dict[str, Any] = {
        "id": str(uuid.uuid4()),
        "type": record_type,
        "title": title,
        "created_at": now - dt.timedelta(days=180),
        "updated_at": updated,
    }
    data.update(extra)
    return VaultRecord(**data)


def _seed_vault(vault: Any, seed_dir: Path) -> dict[str, VaultRecord]:
    """Create a realistic, entirely fabricated demo vault and return key records by name."""
    seed_dir.mkdir(parents=True, exist_ok=True)
    now = dt.datetime.now(dt.UTC)
    old = now - dt.timedelta(days=420)
    saved: dict[str, VaultRecord] = {}

    def add(key: str, record: VaultRecord) -> VaultRecord:
        created = vault.create_record(record)
        saved[key] = created
        return created

    add(
        "github",
        _record(
            "login",
            "GitHub",
            minutes_ago=2,
            favorite=True,
            username="alex.rivera@example.com",
            password="Nimbus!Falcon#Ridge42",
            url="https://github.com",
            tags=["work", "developer"],
            notes=(
                "Hardware key registered for two-factor authentication.\n"
                "Recovery codes are stored in the encrypted attachment."
            ),
            password_changed_at=now - dt.timedelta(days=18),
            totp={
                "secret": TOTP_GITHUB,
                "issuer": "GitHub",
                "account": "alex.rivera",
                "algorithm": "SHA1",
                "digits": 6,
                "period": 30,
            },
            custom_fields=[
                {
                    "label": "SSH key fingerprint",
                    "value": "SHA256:Vq3n8Yp2Lr4Tf6Wm9Xc1Za5Bd7Ee0Gg",
                    "concealed": False,
                }
            ],
        ),
    )
    add(
        "cloud",
        _record(
            "login",
            "Cloud Console",
            minutes_ago=18,
            favorite=True,
            username="alex.admin@example.com",
            password="Velvet!Comet#Orbit58",
            url="https://console.cloud.example",
            tags=["work"],
            notes="Production access uses the hardware key.",
            password_changed_at=now - dt.timedelta(days=46),
        ),
    )
    add(
        "mail_old",
        _record(
            "login",
            "Personal Mail",
            minutes_ago=52,
            username="alex.rivera@example.com",
            password=SHARED_PASSWORD,
            url="https://mail.example.com",
            tags=["personal", "email"],
            notes="Main personal inbox.",
            password_changed_at=old,
        ),
    )
    add(
        "payroll",
        _record(
            "login",
            "Acme Payroll",
            minutes_ago=95,
            username="arivera",
            password="summer2024",
            url="https://payroll.acme.example",
            tags=["work"],
            password_changed_at=now - dt.timedelta(days=70),
        ),
    )
    add(
        "visa",
        _record(
            "card",
            "Visa •••• 4242",
            minutes_ago=170,
            favorite=True,
            cardholder="ALEX RIVERA",
            card_number="4242 4242 4242 4242",
            card_expiry="09/29",
            card_cvv="123",
            tags=["finance"],
            notes="Primary travel card. Travel notice enabled.",
        ),
    )
    add(
        "proton",
        _record(
            "totp",
            "Proton Mail",
            minutes_ago=240,
            tags=["personal"],
            totp={
                "secret": TOTP_PROTON,
                "issuer": "Proton",
                "account": "alex.rivera@proton.example",
                "algorithm": "SHA1",
                "digits": 6,
                "period": 30,
            },
        ),
    )
    add(
        "note",
        _record(
            "note",
            "Passport renewal",
            minutes_ago=380,
            tags=["personal", "documents"],
            body=(
                "Application reference: PA-74-2091-4482\n\n"
                "Appointment: first Tuesday of next month, 10:30 at the central post office.\n"
                "Bring: current passport, two photos, proof of address, payment card.\n\n"
                "Photos are in the fireproof box in the study."
            ),
        ),
    )
    add(
        "gitlab",
        _record(
            "totp",
            "GitLab",
            minutes_ago=540,
            tags=["work"],
            totp={
                "secret": TOTP_GITLAB,
                "issuer": "GitLab",
                "account": "alex.rivera",
                "algorithm": "SHA1",
                "digits": 6,
                "period": 30,
            },
        ),
    )
    add(
        "wifi",
        _record(
            "custom",
            "Home Wi-Fi",
            minutes_ago=760,
            tags=["home"],
            notes="Guest network is disabled.",
            custom_fields=[
                {"label": "Network (SSID)", "value": "RiveraNest-5G", "concealed": False},
                {"label": "Password", "value": "Willow!Harbor#73Stone", "concealed": True},
            ],
        ),
    )
    add(
        "identity",
        _record(
            "identity",
            "Driver's licence",
            minutes_ago=1600,
            tags=["documents"],
            full_name="Alex Rivera",
            email="alex.rivera@example.com",
            phone="+1 (555) 010-0199",
            address="1842 Orchard Lane\nPortland, OR 97205\nUnited States",
            date_of_birth="1988-04-12",
            id_number="D1234567",
            notes="Renew before 2031-04-12.",
        ),
    )
    add(
        "old_forum",
        _record(
            "login",
            "Old Forum",
            minutes_ago=3000,
            username="alex_rivera",
            password="qwerty123",
            url="https://forum.old.example",
            tags=["personal"],
            password_changed_at=old,
        ),
    )
    add(
        "mail_duplicate",
        _record(
            "login",
            "Personal Mail (old alias)",
            minutes_ago=4400,
            username="alex.rivera@example.com",
            password=SHARED_PASSWORD,
            url="https://mail.example.com",
            tags=["personal"],
            notes="Old alias kept in case a service still uses it.",
        ),
    )

    seed_files = {
        "github-recovery-codes.txt": (
            "GitHub recovery codes (demo)\na1b2c-3d4e5\nf6g7h-8i9j0\nk1l2m-3n4o5\n"
        ),
        "ssh-host-fingerprints.txt": (
            "github.com ssh-ed25519 "
            "AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl\n"
            "gitlab.com ssh-ed25519 "
            "AAAAC3NzaC1lZDI1NTE5AAAAIAfuCHKVTjquxvt6CM6tdG4SLp1Btn/nOeHHE5UOzRdf\n"
        ),
    }
    for name, text in seed_files.items():
        source = seed_dir / name
        source.write_text(text, encoding="utf-8")
        vault.add_attachment(saved["github"].id, source)
    return saved


def main() -> int:
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    work_dir = Path(tempfile.mkdtemp(prefix="ciphernest-screenshots-"))
    data_dir = work_dir / "data"
    app = QApplication([])
    app.setApplicationName("CipherNest")
    apply_theme(app, "dark")

    controller = ApplicationController(AppPaths.resolve(data_dir), kdf_config_factory=_fast_kdf)
    window: ApplicationWindow | None = None
    try:
        controller.start()
        window = ApplicationWindow(controller, synchronous_runner=True, enable_tray=False)
        window.resize(*WINDOW_SIZE)
        window.show()
        _settle(220)

        # --- Authentication and first-run setup ------------------------------------
        _capture(window, "01-welcome.png")
        auth = window.auth_screen
        assert auth is not None
        auth.welcome_create_button.click()
        _settle()
        password_field, confirm_field = auth.setup_fields()
        password_field.setText(DEMO_MASTER)
        confirm_field.setText(DEMO_MASTER)
        _capture(window, "02-create-vault.png")
        auth._setup_continue_button.click()
        _settle()
        assert auth.current_page() == _PAGE_SETUP_2
        _capture(window, "03-recovery-key.png")
        auth._recovery_ack.setChecked(True)
        auth._create_button.click()
        _settle(260)
        assert window.shell is not None and window.current_view() == "shell"

        # --- Seed the encrypted demo vault -----------------------------------------
        vault = controller.require_session().vault
        saved = _seed_vault(vault, work_dir / "seed-files")
        shell = window.shell
        assert shell is not None

        # --- Dashboard and items ---------------------------------------------------
        shell.nav_button("overview").click()
        _capture(window, "04-overview.png")

        shell.open_record(saved["github"].id)
        _capture(window, "05-item-details.png")

        editor = RecordEditorDialog(window, on_submit=lambda record: record, record=saved["github"])
        editor.show()
        _settle(220)
        _capture(editor, "06-item-editor.png")
        editor.close()
        editor.deleteLater()
        _settle()

        # --- Tools and settings ----------------------------------------------------
        shell.nav_button("generator").click()
        _capture(window, "07-generator.png")

        shell.nav_button("authenticator").click()
        _capture(window, "08-authenticator.png")

        shell.nav_button("security").click()
        _capture(window, "09-security-center.png")

        shell.nav_button("settings").click()
        page = shell.settings
        page.select_tab_named("General")
        _capture(window, "10-settings-general.png")
        page.select_tab_named("Security")
        _capture(window, "11-settings-security.png")
        page.select_tab_named("Backup & Restore")
        _capture(window, "12-settings-backup.png")

        # --- Locked state ----------------------------------------------------------
        window.lock("manual")
        _settle(200)
        assert window.current_view() == "auth"
        _capture(window, "13-unlock.png")
        return 0
    finally:
        if window is not None:
            with contextlib.suppress(Exception):
                window.shutdown()
            with contextlib.suppress(Exception):
                window.close()
            window.deleteLater()
        with contextlib.suppress(Exception):
            controller.shutdown()
        QApplication.processEvents()
        shutil.rmtree(work_dir, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
