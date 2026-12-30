"""Locked-state UI: welcome, first-time setup, unlock, recovery reset, restore entry."""

from __future__ import annotations

from typing import Any

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QCheckBox,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QSizePolicy,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from ciphernest.core.constants import APP_NAME, APP_TAGLINE, MIN_MASTER_PASSWORD_LEN
from ciphernest.core.errors import ThrottleError
from ciphernest.security.recovery import generate_recovery_key
from ciphernest.security.strength import estimate_strength, master_password_error
from ciphernest.services.controller import ApplicationController
from ciphernest.ui import icons
from ciphernest.ui.components import (
    PasswordField,
    StrengthMeter,
    make_button,
    make_label,
)
from ciphernest.ui.themes import current_tokens, mono_font
from ciphernest.ui.worker import TaskRunner, error_message

_PAGE_WELCOME = 0
_PAGE_SETUP_1 = 1
_PAGE_SETUP_2 = 2
_PAGE_UNLOCK_PASSWORD = 3
_PAGE_UNLOCK_RECOVERY = 4
_PAGE_RESET_PASSWORD = 5
_PAGE_DAMAGED = 6


class AuthScreen(QWidget):
    """Authentication stack shown whenever the vault is locked."""

    unlocked = Signal()
    restore_requested = Signal()
    copy_requested = Signal(str, str)  # value, human label

    def __init__(
        self,
        controller: ApplicationController,
        runner: TaskRunner,
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.setObjectName("AuthRoot")
        self.controller = controller
        self.runner = runner
        self._setup_password = ""  # nosec B105 - empty wipe buffer for the setup password
        self._recovery_key = ""  # nosec B105 - empty wipe buffer for the recovery key
        self._busy = False
        self._busy_button: QPushButton | None = None
        self._busy_button_text = ""

        self._inputs: list[QWidget] = []
        self._link_buttons: list[QPushButton] = []
        self._primary_buttons: list[QPushButton] = []

        self._build_ui()
        self.refresh()

    # ------------------------------------------------------------------ construction
    def _build_ui(self) -> None:
        root = QHBoxLayout(self)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)
        root.addWidget(self._build_brand_panel(), 5)

        right = QWidget()
        right_layout = QHBoxLayout(right)
        right_layout.setContentsMargins(36, 28, 56, 28)
        right_layout.addStretch(1)
        card = QFrame()
        card.setObjectName("AuthCard")
        card.setFixedWidth(486)
        card_layout = QVBoxLayout(card)
        card_layout.setContentsMargins(34, 30, 34, 30)
        self.stack = QStackedWidget()
        self.stack.setSizePolicy(QSizePolicy.Policy.Preferred, QSizePolicy.Policy.Preferred)
        card_layout.addWidget(self.stack)
        right_layout.addWidget(card, 0, Qt.AlignmentFlag.AlignVCenter)
        right_layout.addStretch(1)
        root.addWidget(right, 6)

        self.stack.addWidget(self._build_welcome_page())
        self.stack.addWidget(self._build_setup_step1())
        self.stack.addWidget(self._build_setup_step2())
        self.stack.addWidget(self._build_unlock_password())
        self.stack.addWidget(self._build_unlock_recovery())
        self.stack.addWidget(self._build_reset_password())
        self.stack.addWidget(self._build_damaged_page())

    def _build_brand_panel(self) -> QWidget:
        t = current_tokens()
        panel = QWidget()
        panel.setObjectName("BrandPanel")
        layout = QVBoxLayout(panel)
        layout.setContentsMargins(72, 56, 48, 48)
        layout.setSpacing(0)

        mark = QLabel()
        mark.setPixmap(icons.brand_pixmap(96, t["accent"]))
        mark.setFixedSize(96, 96)
        layout.addWidget(mark)
        layout.addSpacing(18)
        name = QLabel(APP_NAME)
        name.setObjectName("BrandName")
        layout.addWidget(name)
        tagline = QLabel(APP_TAGLINE)
        tagline.setObjectName("BrandTagline")
        tagline.setWordWrap(True)
        tagline.setMaximumWidth(420)
        layout.addSpacing(6)
        layout.addWidget(tagline)
        layout.addSpacing(34)

        heading = make_label("Your passwords, in your hands.", "pageTitle", wrap=True)
        heading.setMaximumWidth(420)
        layout.addWidget(heading)
        layout.addSpacing(12)
        body = make_label(
            "CipherNest keeps your logins, notes, cards, and files encrypted on this device "
            "with Argon2id and AES-256-GCM. No account, no cloud, no telemetry.",
            "body",
            wrap=True,
        )
        body.setMaximumWidth(430)
        layout.addWidget(body)
        layout.addSpacing(26)
        for statement in (
            "Encrypted on this device",
            "Works fully offline",
            "Open source, auditable design",
        ):
            row = QHBoxLayout()
            row.setSpacing(10)
            glyph = QLabel()
            glyph.setPixmap(icons.pixmap("check-circle", t["accent"], 18))
            glyph.setFixedSize(20, 20)
            row.addWidget(glyph)
            text = make_label(statement, "body")
            row.addWidget(text, 1)
            layout.addLayout(row)
            layout.addSpacing(10)
        layout.addStretch(1)
        footer = make_label("Local-first  ·  No accounts  ·  No tracking", "caption")
        layout.addWidget(footer)
        return panel

    def _mark(self, icon_name: str, size: int = 34, box: int = 60) -> QFrame:
        t = current_tokens()
        holder = QFrame()
        holder.setFixedSize(box, box)
        holder.setStyleSheet(
            f"background: {t['accent_soft']}; border: 1px solid {t['accent_soft_border']}; "
            f"border-radius: {box // 3}px;"
        )
        row = QHBoxLayout(holder)
        row.setContentsMargins(0, 0, 0, 0)
        glyph = QLabel()
        glyph.setAlignment(Qt.AlignmentFlag.AlignCenter)
        glyph.setPixmap(icons.pixmap(icon_name, t["accent"], size))
        row.addWidget(glyph)
        return holder

    @staticmethod
    def _page() -> tuple[QWidget, QVBoxLayout]:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(14)
        return page, layout

    def _register_inputs(self, *widgets: QWidget) -> None:
        self._inputs.extend(widgets)

    def _register_primary(self, button: QPushButton) -> QPushButton:
        self._primary_buttons.append(button)
        return button

    def _register_link(self, button: QPushButton) -> QPushButton:
        self._link_buttons.append(button)
        return button

    def _error_label(self) -> QLabel:
        label = make_label("", "error", wrap=True)
        label.setVisible(False)
        return label

    def _build_welcome_page(self) -> QWidget:
        page, layout = self._page()
        layout.addWidget(self._mark("lock", 30, 56), 0, Qt.AlignmentFlag.AlignLeft)
        layout.addWidget(make_label("Welcome to CipherNest", "pageTitle", wrap=True))
        layout.addWidget(
            make_label(
                "Your personal vault lives only on this computer. Create a vault to start "
                "storing passwords, secure notes, cards, identities, and authenticator codes — "
                "everything is encrypted before it is written to disk.",
                "body",
                wrap=True,
            )
        )
        layout.addSpacing(6)
        self.welcome_create_button = self._register_primary(
            make_button("Create your vault", variant="primary", on_click=self.start_setup)
        )
        self.welcome_create_button.setMinimumHeight(42)
        layout.addWidget(self.welcome_create_button)
        row = QHBoxLayout()
        row.setSpacing(12)
        restore = self._register_link(
            make_button(
                "Restore from backup…",
                variant="link",
                on_click=lambda: self.restore_requested.emit(),
            )
        )
        row.addWidget(restore)
        row.addStretch(1)
        layout.addLayout(row)
        layout.addWidget(
            make_label(
                "A vault can also be restored from an encrypted backup on the unlock screen.",
                "muted",
                wrap=True,
            )
        )
        return page

    def _step_chips(self) -> tuple[QWidget, QLabel, QLabel]:
        row_widget = QWidget()
        row_widget.setSizePolicy(QSizePolicy.Policy.Preferred, QSizePolicy.Policy.Fixed)
        row = QHBoxLayout(row_widget)
        row.setContentsMargins(0, 0, 0, 0)
        row.setSpacing(8)
        chip1 = QLabel("1  Password")
        chip1.setObjectName("StepChip")
        chip1.setProperty("active", "true")
        chip2 = QLabel("2  Recovery key")
        chip2.setObjectName("StepChip")
        chip2.setProperty("active", "false")
        for chip in (chip1, chip2):
            chip.setSizePolicy(QSizePolicy.Policy.Fixed, QSizePolicy.Policy.Fixed)
        row.addWidget(chip1)
        row.addWidget(chip2)
        row.addStretch(1)
        return row_widget, chip1, chip2

    def _build_setup_step1(self) -> QWidget:
        page, layout = self._page()
        chips, self._chip1, self._chip2 = self._step_chips()
        layout.addWidget(chips)
        layout.addWidget(make_label("Create your master password", "pageTitle", wrap=True))
        layout.addWidget(
            make_label(
                "This password encrypts your vault on this device. It is never stored or sent "
                "anywhere, so nobody — including CipherNest — can recover it for you.",
                "body",
                wrap=True,
            )
        )
        self._setup_pw = PasswordField("Master password")
        self._setup_pw.setFont(mono_font(10.5))
        self._setup_pw.setMinimumHeight(40)
        layout.addWidget(make_label("Master password", "fieldLabel"))
        layout.addWidget(self._setup_pw)
        self._setup_confirm = PasswordField("Confirm master password")
        self._setup_confirm.setFont(mono_font(10.5))
        self._setup_confirm.setMinimumHeight(40)
        layout.addWidget(make_label("Confirm password", "fieldLabel"))
        layout.addWidget(self._setup_confirm)
        self._setup_meter = StrengthMeter()
        layout.addWidget(self._setup_meter)
        layout.addWidget(
            make_label(
                f"At least {MIN_MASTER_PASSWORD_LEN} characters. A long passphrase or random "
                "password works best. zxcvbn rates it locally as you type.",
                "muted",
                wrap=True,
            )
        )
        self._setup_step1_error = self._error_label()
        layout.addWidget(self._setup_step1_error)
        row = QHBoxLayout()
        row.setSpacing(10)
        back = self._register_link(
            make_button("Back", variant="ghost", on_click=self._setup_back_to_welcome)
        )
        self._setup_continue_button = self._register_primary(
            make_button("Continue", variant="primary", on_click=self._setup_continue)
        )
        self._setup_continue_button.setMinimumHeight(40)
        row.addWidget(back)
        row.addStretch(1)
        row.addWidget(self._setup_continue_button)
        layout.addLayout(row)
        self._setup_pw.textChanged.connect(self._update_setup_strength)
        self._setup_pw.returnPressed.connect(self._setup_continue)
        self._setup_confirm.returnPressed.connect(self._setup_continue)
        self._register_inputs(self._setup_pw, self._setup_confirm)
        return page

    def _build_setup_step2(self) -> QWidget:
        page, layout = self._page()
        chips, chip1, chip2 = self._step_chips()
        chip1.setProperty("active", "false")
        chip2.setProperty("active", "true")
        layout.addWidget(chips)
        layout.addWidget(make_label("Save your recovery key", "pageTitle", wrap=True))
        layout.addWidget(
            make_label(
                "Write this key down or store it somewhere safe. It is the only way to regain "
                "access if you forget your master password. CipherNest does not keep a copy.",
                "body",
                wrap=True,
            )
        )
        self._recovery_display = make_label(
            "", "recoveryKey", wrap=True, selectable=True, mono=True
        )
        self._recovery_display.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        layout.addWidget(self._recovery_display)
        copy_row = QHBoxLayout()
        copy_button = self._register_link(
            make_button(
                "Copy key",
                variant="ghost",
                icon_name="copy",
                on_click=self._copy_recovery_key,
            )
        )
        copy_row.addWidget(copy_button)
        copy_row.addWidget(
            make_label("Copied secrets clear from the clipboard automatically.", "muted")
        )
        copy_row.addStretch(1)
        layout.addLayout(copy_row)
        self._recovery_ack = QCheckBox("I have saved my recovery key somewhere safe")
        self._recovery_ack.toggled.connect(lambda _checked: self._refresh_create_enabled())
        self._register_inputs(self._recovery_ack)
        layout.addWidget(self._recovery_ack)
        self._setup_step2_error = self._error_label()
        layout.addWidget(self._setup_step2_error)
        row = QHBoxLayout()
        row.setSpacing(10)
        back = self._register_link(
            make_button("Back", variant="ghost", on_click=self._setup_back_to_step1)
        )
        self._create_button = self._register_primary(
            make_button("Create vault", variant="primary", on_click=self._setup_create)
        )
        self._create_button.setMinimumHeight(40)
        self._create_button.setEnabled(False)
        row.addWidget(back)
        row.addStretch(1)
        row.addWidget(self._create_button)
        layout.addLayout(row)
        return page

    def _build_unlock_password(self) -> QWidget:
        page, layout = self._page()
        layout.addWidget(self._mark("lock", 32, 60), 0, Qt.AlignmentFlag.AlignLeft)
        layout.addWidget(make_label("Welcome back", "pageTitle"))
        layout.addWidget(
            make_label(
                "Enter your master password to decrypt the vault on this device.",
                "body",
                wrap=True,
            )
        )
        self._unlock_pw = PasswordField("Master password")
        self._unlock_pw.setFont(mono_font(10.5))
        self._unlock_pw.setMinimumHeight(42)
        layout.addWidget(make_label("Master password", "fieldLabel"))
        layout.addWidget(self._unlock_pw)
        self._unlock_password_error = self._error_label()
        layout.addWidget(self._unlock_password_error)
        self._unlock_button = self._register_primary(
            make_button("Unlock", variant="primary", on_click=self._unlock_with_password)
        )
        self._unlock_button.setMinimumHeight(42)
        layout.addWidget(self._unlock_button)
        row = QHBoxLayout()
        row.setSpacing(16)
        row.addWidget(
            self._register_link(
                make_button(
                    "Use recovery key instead",
                    variant="link",
                    on_click=lambda: self._show_page(_PAGE_UNLOCK_RECOVERY),
                )
            )
        )
        row.addWidget(
            self._register_link(
                make_button(
                    "Restore from backup…",
                    variant="link",
                    on_click=lambda: self.restore_requested.emit(),
                )
            )
        )
        row.addStretch(1)
        layout.addLayout(row)
        layout.addWidget(
            make_label(
                "Failed attempts are delayed in this window only; the vault file itself is "
                "protected by Argon2id.",
                "muted",
                wrap=True,
            )
        )
        self._unlock_pw.returnPressed.connect(self._unlock_with_password)
        self._register_inputs(self._unlock_pw)
        return page

    def _build_unlock_recovery(self) -> QWidget:
        page, layout = self._page()
        layout.addWidget(self._mark("key", 30, 56), 0, Qt.AlignmentFlag.AlignLeft)
        layout.addWidget(make_label("Use your recovery key", "pageTitle", wrap=True))
        layout.addWidget(
            make_label(
                "Type or paste the 52-character recovery key you saved when you created the "
                "vault. Spaces, dashes, and letter case are ignored.",
                "body",
                wrap=True,
            )
        )
        self._recovery_input = PasswordField("Recovery key (13 groups of 4)")
        self._recovery_input.setFont(mono_font(10.5))
        self._recovery_input.setMinimumHeight(42)
        layout.addWidget(make_label("Recovery key", "fieldLabel"))
        layout.addWidget(self._recovery_input)
        self._unlock_recovery_error = self._error_label()
        layout.addWidget(self._unlock_recovery_error)
        self._unlock_recovery_button = self._register_primary(
            make_button(
                "Unlock with recovery key", variant="primary", on_click=self._unlock_with_recovery
            )
        )
        self._unlock_recovery_button.setMinimumHeight(42)
        layout.addWidget(self._unlock_recovery_button)
        row = QHBoxLayout()
        row.setSpacing(16)
        row.addWidget(
            self._register_link(
                make_button(
                    "Forgot password? Reset it with recovery key",
                    variant="link",
                    on_click=lambda: self._show_page(_PAGE_RESET_PASSWORD),
                )
            )
        )
        row.addStretch(1)
        layout.addLayout(row)
        back = self._register_link(
            make_button(
                "Use master password instead",
                variant="ghost",
                icon_name="arrow-left",
                on_click=lambda: self._show_page(_PAGE_UNLOCK_PASSWORD),
            )
        )
        layout.addWidget(back, 0, Qt.AlignmentFlag.AlignLeft)
        self._recovery_input.returnPressed.connect(self._unlock_with_recovery)
        self._register_inputs(self._recovery_input)
        return page

    def _build_reset_password(self) -> QWidget:
        page, layout = self._page()
        layout.addWidget(make_label("Reset master password", "pageTitle", wrap=True))
        layout.addWidget(
            make_label(
                "Enter your recovery key, then choose a new master password. Your encrypted "
                "items stay exactly as they are; only the password that unlocks them changes.",
                "body",
                wrap=True,
            )
        )
        self._reset_key = PasswordField("Recovery key")
        self._reset_key.setFont(mono_font(10.5))
        self._reset_key.setMinimumHeight(38)
        self._reset_new = PasswordField("New master password")
        self._reset_new.setFont(mono_font(10.5))
        self._reset_new.setMinimumHeight(38)
        self._reset_confirm = PasswordField("Confirm new master password")
        self._reset_confirm.setFont(mono_font(10.5))
        self._reset_confirm.setMinimumHeight(38)
        layout.addWidget(make_label("Recovery key", "fieldLabel"))
        layout.addWidget(self._reset_key)
        layout.addWidget(make_label("New master password", "fieldLabel"))
        layout.addWidget(self._reset_new)
        layout.addWidget(make_label("Confirm new password", "fieldLabel"))
        layout.addWidget(self._reset_confirm)
        self._reset_meter = StrengthMeter()
        layout.addWidget(self._reset_meter)
        self._reset_error = self._error_label()
        layout.addWidget(self._reset_error)
        row = QHBoxLayout()
        row.setSpacing(10)
        back = self._register_link(
            make_button(
                "Back",
                variant="ghost",
                on_click=lambda: self._show_page(_PAGE_UNLOCK_RECOVERY),
            )
        )
        self._reset_button = self._register_primary(
            make_button("Reset & unlock", variant="primary", on_click=self._reset_password)
        )
        self._reset_button.setMinimumHeight(40)
        row.addWidget(back)
        row.addStretch(1)
        row.addWidget(self._reset_button)
        layout.addLayout(row)
        self._reset_new.textChanged.connect(self._update_reset_strength)
        self._reset_confirm.returnPressed.connect(self._reset_password)
        self._reset_key.returnPressed.connect(self._reset_password)
        self._register_inputs(self._reset_key, self._reset_new, self._reset_confirm)
        return page

    def _build_damaged_page(self) -> QWidget:
        page, layout = self._page()
        layout.addWidget(self._mark("warning", 30, 56), 0, Qt.AlignmentFlag.AlignLeft)
        layout.addWidget(make_label("Vault needs attention", "pageTitle", wrap=True))
        layout.addWidget(
            make_label(
                "CipherNest found vault data in this data directory, but the vault is "
                "incomplete or damaged and cannot be unlocked.",
                "body",
                wrap=True,
            )
        )
        layout.addWidget(
            make_label(
                "If you have a CipherNest backup (.cnbak or .cnauto), restore it to recover "
                "your vault. Avoid deleting files in the data directory until you have done so.",
                "body",
                wrap=True,
            )
        )
        restore = self._register_primary(
            make_button(
                "Restore from backup…",
                variant="primary",
                on_click=lambda: self.restore_requested.emit(),
            )
        )
        restore.setMinimumHeight(42)
        layout.addWidget(restore)
        return page

    # ------------------------------------------------------------------ flow
    def _show_page(self, index: int) -> None:
        self.stack.setCurrentIndex(index)
        for label in (
            self._setup_step1_error,
            self._setup_step2_error,
            self._unlock_password_error,
            self._unlock_recovery_error,
            self._reset_error,
        ):
            label.setVisible(False)
        if index == _PAGE_SETUP_1:
            self._setup_pw.setFocus()
        elif index == _PAGE_UNLOCK_PASSWORD:
            self._unlock_pw.setFocus()
        elif index == _PAGE_UNLOCK_RECOVERY:
            self._recovery_input.setFocus()
        elif index == _PAGE_RESET_PASSWORD:
            self._reset_key.setFocus()

    def refresh(self) -> None:
        """Reset to the appropriate locked-state page."""
        self._clear_secrets()
        self._busy = False
        self._busy_button = None
        self._apply_busy_state()
        self._recovery_ack.setChecked(False)
        self._create_button.setEnabled(False)
        if self.controller.has_complete_vault():
            self._show_page(_PAGE_UNLOCK_PASSWORD)
        elif self.controller.has_vault():
            self._show_page(_PAGE_DAMAGED)
        else:
            self._show_page(_PAGE_WELCOME)

    def current_page(self) -> int:
        return self.stack.currentIndex()

    def _clear_secrets(self) -> None:
        self._setup_password = ""  # nosec B105 - wiping the buffer, not assigning a credential
        self._recovery_key = ""  # nosec B105 - wiping the buffer, not assigning a credential
        for field in (
            self._setup_pw,
            self._setup_confirm,
            self._unlock_pw,
            self._recovery_input,
            self._reset_key,
            self._reset_new,
            self._reset_confirm,
        ):
            field.clear()
            if hasattr(field, "hide_value"):
                field.hide_value()
        self._recovery_display.clear()
        self._setup_meter.set_strength(None)
        self._reset_meter.set_strength(None)

    def _show_error(self, label: QLabel, message: str) -> None:
        label.setText(message)
        label.setVisible(bool(message))

    def _apply_busy_state(self) -> None:
        enabled = not self._busy
        for widget in (*self._inputs, *self._link_buttons, *self._primary_buttons):
            widget.setEnabled(enabled)
        if not self._busy:
            self._refresh_create_enabled()

    def _refresh_create_enabled(self) -> None:
        self._create_button.setEnabled(
            not self._busy and self._recovery_ack.isChecked() and bool(self._recovery_key)
        )

    def _submit(
        self,
        button: QPushButton,
        busy_text: str,
        fn: Any,
        *,
        error_label: QLabel,
        on_success: Any,
        on_error: Any = None,
    ) -> None:
        if self._busy:
            return
        self._busy = True
        self._busy_button = button
        self._busy_button_text = button.text()
        button.setText(busy_text)
        self._apply_busy_state()
        error_label.setVisible(False)

        def failed(exc: BaseException) -> None:
            self._show_error(error_label, error_message(exc))
            if on_error is not None:
                on_error(exc)

        def finished() -> None:
            self._busy = False
            if self._busy_button is not None:
                self._busy_button.setText(self._busy_button_text)
            self._busy_button = None
            self._apply_busy_state()

        if not self.runner.submit(fn, on_success=on_success, on_error=failed, on_done=finished):
            self._busy = False
            finished()

    def _complete_unlock(self, _result: object = None) -> None:
        self._clear_secrets()
        self.unlocked.emit()

    # ------------------------------------------------------------------ setup handlers
    def start_setup(self) -> None:
        self._clear_secrets()
        self._setup_step1_error.setVisible(False)
        self._setup_step2_error.setVisible(False)
        self._show_page(_PAGE_SETUP_1)

    def _setup_back_to_welcome(self) -> None:
        self._clear_secrets()
        self._show_page(_PAGE_WELCOME)

    def _update_setup_strength(self, text: str) -> None:
        self._setup_meter.set_strength(estimate_strength(text) if text else None)

    def _update_reset_strength(self, text: str) -> None:
        self._reset_meter.set_strength(estimate_strength(text) if text else None)

    def _setup_continue(self) -> None:
        if self._busy:
            return
        password = self._setup_pw.text()
        confirm = self._setup_confirm.text()
        self._setup_step1_error.setVisible(False)
        if not password or not confirm:
            self._show_error(self._setup_step1_error, "Enter and confirm a master password.")
            return
        problem = master_password_error(password, confirm=confirm)
        if problem:
            self._show_error(self._setup_step1_error, problem)
            return
        self._setup_password = password
        self._recovery_key = generate_recovery_key()
        self._recovery_display.setText(self._recovery_key)
        self._recovery_ack.setChecked(False)
        self._refresh_create_enabled()
        self._set_step(2)
        self._show_page(_PAGE_SETUP_2)

    def _set_step(self, step: int) -> None:
        from ciphernest.ui.themes import repolish

        self._chip1.setProperty("active", "true" if step == 1 else "false")
        self._chip2.setProperty("active", "true" if step == 2 else "false")
        repolish(self._chip1)
        repolish(self._chip2)

    def _setup_back_to_step1(self) -> None:
        self._clear_secrets()
        self._setup_step2_error.setVisible(False)
        self._set_step(1)
        self._create_button.setEnabled(False)
        self._show_page(_PAGE_SETUP_1)

    def _copy_recovery_key(self) -> None:
        if self._recovery_key:
            self.copy_requested.emit(self._recovery_key, "Recovery key")

    def _setup_create(self) -> None:
        if self._busy:
            return
        self._setup_step2_error.setVisible(False)
        if not self._setup_password or not self._recovery_key:
            self._show_error(self._setup_step2_error, "Go back and choose a master password first.")
            return
        if not self._recovery_ack.isChecked():
            self._show_error(
                self._setup_step2_error,
                "Confirm that you have saved your recovery key before creating the vault.",
            )
            return
        password = self._setup_password
        recovery = self._recovery_key
        self._submit(
            self._create_button,
            "Creating vault…",
            lambda: self.controller.setup_vault(password, password, recovery),
            error_label=self._setup_step2_error,
            on_success=self._complete_unlock,
        )

    # ------------------------------------------------------------------ unlock handlers
    def _unlock_with_password(self) -> None:
        if self._busy:
            return
        password = self._unlock_pw.text()
        if not password:
            self._show_error(self._unlock_password_error, "Enter your master password.")
            return
        self._submit(
            self._unlock_button,
            "Unlocking…",
            lambda: self.controller.unlock(password, "password"),
            error_label=self._unlock_password_error,
            on_success=self._complete_unlock,
            on_error=self._after_unlock_error,
        )

    def _after_unlock_error(self, exc: BaseException) -> None:
        if isinstance(exc, ThrottleError) and self._unlock_pw.text():
            self._unlock_pw.selectAll()
        self._unlock_pw.setFocus()

    def _unlock_with_recovery(self) -> None:
        if self._busy:
            return
        key = self._recovery_input.text()
        if not key.strip():
            self._show_error(self._unlock_recovery_error, "Enter your recovery key.")
            return
        self._submit(
            self._unlock_recovery_button,
            "Unlocking…",
            lambda: self.controller.unlock(key, "recovery"),
            error_label=self._unlock_recovery_error,
            on_success=self._complete_unlock,
            on_error=lambda _exc: self._recovery_input.setFocus(),
        )

    def _reset_password(self) -> None:
        if self._busy:
            return
        key = self._reset_key.text()
        new_password = self._reset_new.text()
        confirm = self._reset_confirm.text()
        self._reset_error.setVisible(False)
        if not key.strip():
            self._show_error(self._reset_error, "Enter your recovery key.")
            return
        if not new_password or not confirm:
            self._show_error(self._reset_error, "Enter and confirm a new master password.")
            return
        problem = master_password_error(new_password, confirm=confirm)
        if problem:
            self._show_error(self._reset_error, problem)
            return
        self._submit(
            self._reset_button,
            "Resetting…",
            lambda: self.controller.reset_password_with_recovery(key, new_password, confirm),
            error_label=self._reset_error,
            on_success=self._complete_unlock,
        )

    # ------------------------------------------------------------------ test helpers
    def recovery_key_value(self) -> str:
        return self._recovery_key

    def setup_fields(self) -> tuple[QLineEdit, QLineEdit]:
        return self._setup_pw, self._setup_confirm

    def unlock_fields(self) -> dict[str, Any]:
        return {
            "password": self._unlock_pw,
            "password_button": self._unlock_button,
            "recovery": self._recovery_input,
            "recovery_button": self._unlock_recovery_button,
            "reset_key": self._reset_key,
            "reset_new": self._reset_new,
            "reset_confirm": self._reset_confirm,
            "reset_button": self._reset_button,
        }
