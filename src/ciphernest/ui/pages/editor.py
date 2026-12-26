"""Create/edit dialog for every vault record type, including TOTP setup and QR import."""

from __future__ import annotations

import uuid
from collections.abc import Callable
from typing import Any

from pydantic import ValidationError as PydanticValidationError
from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDialog,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QLayout,
    QLineEdit,
    QPlainTextEdit,
    QScrollArea,
    QSpinBox,
    QVBoxLayout,
    QWidget,
)

from ciphernest.core.constants import MAX_NOTE_BODY_CHARS
from ciphernest.core.errors import CipherNestError
from ciphernest.models.totp import TotpConfig
from ciphernest.models.vault import CustomField, VaultRecord
from ciphernest.security.generator import (
    MAX_PASSWORD_LENGTH,
    MIN_PASSWORD_LENGTH,
    generate_password,
)
from ciphernest.security.totp import generate_totp, parse_totp_qr
from ciphernest.ui.components import (
    AppDialog,
    IconButton,
    PasswordField,
    make_button,
    make_label,
)
from ciphernest.ui.format import RECORD_TYPE_LABELS, RECORD_TYPE_ORDER
from ciphernest.ui.themes import mono_font
from ciphernest.ui.worker import error_message
from ciphernest.utils.timeutil import utc_now

_TOTP_ALGORITHMS = ("SHA1", "SHA256", "SHA512")


def _safe_text_edit(placeholder: str = "", *, max_height: int | None = None) -> QPlainTextEdit:
    edit = QPlainTextEdit()
    edit.setPlaceholderText(placeholder)
    edit.setTabChangesFocus(True)
    if max_height is not None:
        edit.setMaximumHeight(max_height)
    return edit


def _field(label: str, widget: QWidget | QLayout) -> QWidget:
    box = QWidget()
    layout = QVBoxLayout(box)
    layout.setContentsMargins(0, 0, 0, 0)
    layout.setSpacing(5)
    layout.addWidget(make_label(label, "fieldLabel"))
    if isinstance(widget, QLayout):
        layout.addLayout(widget)
    else:
        layout.addWidget(widget)
    return box


def _safe_pydantic_message(exc: PydanticValidationError) -> str:
    errors = exc.errors()
    if not errors:
        return "Check the fields and try again."
    first = errors[0]
    location = ".".join(str(part) for part in first.get("loc", ()) if isinstance(part, str))
    message = str(first.get("msg", "Invalid value.")).removeprefix("Value error, ")
    return f"{location}: {message}" if location else message


# --------------------------------------------------------------------------- quick generator
class QuickGenerateDialog(QDialog):
    """Small password generator used by the login password field."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setWindowTitle("Generate password")
        self.setModal(True)
        self.setMinimumWidth(460)
        self.generated = ""
        self._password = QLineEdit()
        self._password.setReadOnly(True)
        self._password.setFont(mono_font(11.0))
        self._password.setMinimumHeight(40)
        self._length = QSpinBox()
        self._length.setRange(MIN_PASSWORD_LENGTH, MAX_PASSWORD_LENGTH)
        self._length.setValue(20)
        self._upper = QCheckBox("Uppercase letters")
        self._lower = QCheckBox("Lowercase letters")
        self._digits = QCheckBox("Numbers")
        self._symbols = QCheckBox("Symbols")
        for box in (self._upper, self._lower, self._digits, self._symbols):
            box.setChecked(True)
        self._error = make_label("", "error", wrap=True)
        self._error.setVisible(False)
        outer = QVBoxLayout(self)
        outer.setContentsMargins(24, 22, 24, 20)
        outer.setSpacing(12)
        outer.addWidget(make_label("Generate password", "dialogTitle"))
        outer.addWidget(make_label("Generated locally with the OS secure random source.", "body"))
        outer.addWidget(self._password)
        length_row = QHBoxLayout()
        length_row.addWidget(make_label("Length", "fieldLabel"))
        length_row.addStretch(1)
        length_row.addWidget(self._length)
        outer.addLayout(length_row)
        options = QHBoxLayout()
        options.setSpacing(10)
        for box in (self._upper, self._lower, self._digits, self._symbols):
            options.addWidget(box)
            box.toggled.connect(self._generate)
        options.addStretch(1)
        outer.addLayout(options)
        outer.addWidget(self._error)
        buttons = QHBoxLayout()
        buttons.addWidget(make_button("Regenerate", variant="ghost", on_click=self._generate))
        buttons.addStretch(1)
        buttons.addWidget(make_button("Cancel", variant="ghost", on_click=self.reject))
        self._use_button = make_button("Use password", variant="primary", on_click=self._use)
        buttons.addWidget(self._use_button)
        outer.addLayout(buttons)
        self._length.valueChanged.connect(self._generate)
        self._generate()
        self._use_button.setFocus()

    def _generate(self) -> None:
        try:
            secret = generate_password(
                self._length.value(),
                use_upper=self._upper.isChecked(),
                use_lower=self._lower.isChecked(),
                use_digits=self._digits.isChecked(),
                use_symbols=self._symbols.isChecked(),
            )
        except CipherNestError as exc:
            self.generated = ""
            self._password.clear()
            self._error.setText(error_message(exc))
            self._error.setVisible(True)
            self._use_button.setEnabled(False)
            return
        self.generated = secret.value
        self._password.setText(secret.value)
        self._error.setVisible(False)
        self._use_button.setEnabled(True)

    def _use(self) -> None:
        if self.generated:
            self.accept()


# --------------------------------------------------------------------------- record editor
class RecordEditorDialog(AppDialog):
    """Create or edit a VaultRecord. Validation errors are shown inline and never logged."""

    def __init__(
        self,
        parent: QWidget | None,
        *,
        on_submit: Callable[[VaultRecord], Any],
        record: VaultRecord | None = None,
        default_type: str = "login",
    ) -> None:
        title = "Edit item" if record is not None else "New item"
        super().__init__(parent, title, width=660)
        self.setMinimumHeight(600)
        self.resize(660, 720)
        self.on_submit = on_submit
        self.original = record
        self.saved_record: VaultRecord | None = None
        self._custom_rows: list[dict[str, Any]] = []

        self._scroll_area = QScrollArea()
        self._scroll_area.setWidgetResizable(True)
        self._scroll_area.setFrameShape(QFrame.Shape.NoFrame)
        self._scroll_area.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.form_host = QWidget()
        self.form = QVBoxLayout(self.form_host)
        self.form.setContentsMargins(0, 0, 8, 0)
        self.form.setSpacing(14)
        self._scroll_area.setWidget(self.form_host)
        self.content.addWidget(self._scroll_area, 1)
        self.error_label = make_label("", "error", wrap=True)
        self.error_label.setVisible(False)
        self.content.addWidget(self.error_label)

        self._build_common_top()
        self._build_type_sections()
        self._build_common_bottom()
        self.form.addStretch(1)

        self.cancel_button = make_button("Cancel", variant="ghost", on_click=self.reject)
        self.save_button = make_button("Save item", variant="primary", on_click=self._submit)
        self.save_button.setMinimumHeight(40)
        self.cancel_button.setAutoDefault(False)
        self.save_button.setDefault(True)
        self.footer.addWidget(self.cancel_button)
        self.footer.addWidget(self.save_button)

        if record is not None:
            self._populate(record)
        elif default_type != "login":
            index = self.type_combo.findData(default_type)
            if index >= 0:
                self.type_combo.setCurrentIndex(index)
        self._on_type_changed()
        self.title_edit.setFocus()

    # ------------------------------------------------------------------ construction
    def _build_common_top(self) -> None:
        type_row = QHBoxLayout()
        type_row.setSpacing(10)
        type_row.addWidget(make_label("Type", "fieldLabel"))
        self.type_combo = QComboBox()
        for value in RECORD_TYPE_ORDER:
            self.type_combo.addItem(RECORD_TYPE_LABELS[value], value)
        self.type_combo.setMinimumWidth(220)
        self.type_combo.currentIndexChanged.connect(self._on_type_changed)
        type_row.addWidget(self.type_combo)
        type_row.addStretch(1)
        self.form.addLayout(type_row)

        self.title_edit = QLineEdit()
        self.title_edit.setPlaceholderText("e.g. Personal email, Bank card, Home Wi-Fi")
        self.title_edit.setMaxLength(200)
        self.form.addWidget(_field("Title", self.title_edit))

    def _totp_controls(self, parent_layout: QVBoxLayout) -> dict[str, Any]:
        grid = QWidget()
        grid_layout = QVBoxLayout(grid)
        grid_layout.setContentsMargins(0, 0, 0, 0)
        grid_layout.setSpacing(10)
        row1 = QHBoxLayout()
        row1.setSpacing(10)
        issuer = QLineEdit()
        issuer.setPlaceholderText("e.g. GitHub")
        account = QLineEdit()
        account.setPlaceholderText("e.g. you@example.com")
        row1.addWidget(_field("Issuer", issuer), 1)
        row1.addWidget(_field("Account", account), 1)
        grid_layout.addLayout(row1)
        secret = PasswordField("Base32 secret key")
        secret.setFont(mono_font(10.5))
        grid_layout.addWidget(_field("Secret key", secret))
        row2 = QHBoxLayout()
        row2.setSpacing(10)
        algorithm = QComboBox()
        for value in _TOTP_ALGORITHMS:
            algorithm.addItem(value, value)
        digits = QSpinBox()
        digits.setRange(6, 8)
        digits.setValue(6)
        period = QSpinBox()
        period.setRange(15, 120)
        period.setValue(30)
        period.setSuffix(" s")
        row2.addWidget(_field("Algorithm", algorithm), 1)
        row2.addWidget(_field("Digits", digits), 1)
        row2.addWidget(_field("Period", period), 1)
        grid_layout.addLayout(row2)
        scan = make_button(
            "Scan QR image…",
            variant="soft",
            icon_name="qr",
            on_click=lambda: None,
        )
        scan_row = QHBoxLayout()
        scan_row.addWidget(scan)
        scan_row.addWidget(make_label("Reads an otpauth://totp/ QR image locally.", "muted"))
        scan_row.addStretch(1)
        grid_layout.addLayout(scan_row)
        parent_layout.addWidget(grid)
        controls: dict[str, Any] = {
            "issuer": issuer,
            "account": account,
            "secret": secret,
            "algorithm": algorithm,
            "digits": digits,
            "period": period,
            "scan": scan,
        }
        scan.clicked.connect(lambda _checked=False, c=controls: self._scan_qr(c))
        return controls

    def _section(self) -> tuple[QWidget, QVBoxLayout]:
        box = QWidget()
        layout = QVBoxLayout(box)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(10)
        return box, layout

    def _build_type_sections(self) -> None:
        # Login
        login, ll = self._section()
        username = QLineEdit()
        username.setPlaceholderText("Username or email")
        password = PasswordField("Password")
        password.setFont(mono_font(10.5))
        generate = make_button(
            "Generate", variant="soft", icon_name="wand", on_click=self._quick_generate
        )
        pw_row = QHBoxLayout()
        pw_row.setSpacing(8)
        pw_row.addWidget(password, 1)
        pw_row.addWidget(generate)
        url = QLineEdit()
        url.setPlaceholderText("https://example.com")
        self.totp_enabled = QCheckBox("This login has an authenticator code (TOTP)")
        totp_box = QFrame()
        totp_box.setObjectName("SubCard")
        totp_layout = QVBoxLayout(totp_box)
        totp_layout.setContentsMargins(14, 12, 14, 12)
        login_totp = self._totp_controls(totp_layout)
        totp_box.setVisible(False)
        self.totp_enabled.toggled.connect(totp_box.setVisible)
        ll.addWidget(_field("Username", username))
        ll.addWidget(_field("Password", pw_row))
        ll.addWidget(_field("Website URL", url))
        ll.addWidget(self.totp_enabled)
        ll.addWidget(totp_box)
        self.login: dict[str, Any] = {
            "username": username,
            "password": password,
            "url": url,
            "totp_box": totp_box,
            "totp": login_totp,
        }
        self.sections: dict[str, QWidget] = {"login": login}
        self.form.addWidget(login)

        # Secure note
        note, nl = self._section()
        body = _safe_text_edit("Write your secure note here…")
        body.setMinimumHeight(220)
        self.body_counter = make_label("0 characters", "muted")
        body.textChanged.connect(self._update_body_counter)
        nl.addWidget(_field("Note", body))
        nl.addWidget(self.body_counter, 0, Qt.AlignmentFlag.AlignRight)
        self.note_body = body
        self.sections["note"] = note
        self.form.addWidget(note)

        # Payment card
        card, cl = self._section()
        cardholder = QLineEdit()
        cardholder.setPlaceholderText("Name on card")
        number = QLineEdit()
        number.setPlaceholderText("Card number")
        expiry = QLineEdit()
        expiry.setPlaceholderText("MM/YY")
        cvv = PasswordField("CVV")
        cvv.setMaxLength(8)
        row = QHBoxLayout()
        row.setSpacing(10)
        row.addWidget(_field("Expiry", expiry), 1)
        row.addWidget(_field("CVV", cvv), 1)
        cl.addWidget(_field("Cardholder", cardholder))
        cl.addWidget(_field("Card number", number))
        cl.addLayout(row)
        self.card: dict[str, Any] = {
            "cardholder": cardholder,
            "number": number,
            "expiry": expiry,
            "cvv": cvv,
        }
        self.sections["card"] = card
        self.form.addWidget(card)

        # Identity
        identity, il = self._section()
        full_name = QLineEdit()
        email = QLineEdit()
        email.setPlaceholderText("name@example.com")
        phone = QLineEdit()
        address = _safe_text_edit("Street, city, postal code, country")
        address.setMaximumHeight(84)
        dob = QLineEdit()
        dob.setPlaceholderText("YYYY-MM-DD")
        id_number = PasswordField("ID / passport number")
        id_row = QHBoxLayout()
        id_row.setSpacing(10)
        id_row.addWidget(_field("Date of birth", dob), 1)
        id_row.addWidget(_field("ID number", id_number), 1)
        il.addWidget(_field("Full name", full_name))
        pair = QHBoxLayout()
        pair.setSpacing(10)
        pair.addWidget(_field("Email", email), 1)
        pair.addWidget(_field("Phone", phone), 1)
        il.addLayout(pair)
        il.addWidget(_field("Address", address))
        il.addLayout(id_row)
        self.identity: dict[str, Any] = {
            "full_name": full_name,
            "email": email,
            "phone": phone,
            "address": address,
            "dob": dob,
            "id_number": id_number,
        }
        self.sections["identity"] = identity
        self.form.addWidget(identity)

        # Standalone authenticator
        totp, tl = self._section()
        tl.addWidget(
            make_label(
                "Enter the Base32 secret from the service, or scan its QR image. Codes are "
                "generated locally.",
                "muted",
                wrap=True,
            )
        )
        totp_controls = self._totp_controls(tl)
        self.totp = totp_controls
        self.sections["totp"] = totp
        self.form.addWidget(totp)

        # Custom
        custom, custom_layout = self._section()
        custom_layout.addWidget(
            make_label(
                "Use the Notes and Custom fields sections below for any other kind of item.",
                "muted",
                wrap=True,
            )
        )
        self.sections["custom"] = custom
        self.form.addWidget(custom)

    def _build_common_bottom(self) -> None:
        self.notes_box = QWidget()
        notes_layout = QVBoxLayout(self.notes_box)
        notes_layout.setContentsMargins(0, 0, 0, 0)
        notes_layout.setSpacing(5)
        self.notes_edit = _safe_text_edit("Optional notes")
        self.notes_edit.setMaximumHeight(110)
        notes_layout.addWidget(make_label("Notes", "fieldLabel"))
        notes_layout.addWidget(self.notes_edit)
        self.form.addWidget(self.notes_box)

        self.tags_edit = QLineEdit()
        self.tags_edit.setPlaceholderText("work, finance, personal")
        self.form.addWidget(_field("Tags (comma-separated)", self.tags_edit))

        self.favorite_check = QCheckBox("Mark as favorite")
        self.form.addWidget(self.favorite_check)

        header = QHBoxLayout()
        header.addWidget(make_label("Custom fields", "sectionTitle"))
        header.addStretch(1)
        add_button = make_button(
            "Add field", variant="ghost", icon_name="plus", on_click=self._add_custom_row
        )
        header.addWidget(add_button)
        self.form.addLayout(header)
        self.custom_container = QWidget()
        self.custom_layout = QVBoxLayout(self.custom_container)
        self.custom_layout.setContentsMargins(0, 0, 0, 0)
        self.custom_layout.setSpacing(8)
        self.form.addWidget(self.custom_container)

    # ------------------------------------------------------------------ helpers
    def _update_body_counter(self) -> None:
        length = len(self.note_body.toPlainText())
        self.body_counter.setText(f"{length:,} / {MAX_NOTE_BODY_CHARS:,} characters")
        if length > MAX_NOTE_BODY_CHARS:
            self.body_counter.setProperty("role", "error")
        else:
            self.body_counter.setProperty("role", "muted")
        self.body_counter.style().unpolish(self.body_counter)
        self.body_counter.style().polish(self.body_counter)

    def _quick_generate(self) -> None:
        dialog = QuickGenerateDialog(self)
        if dialog.exec() == QDialog.DialogCode.Accepted and dialog.generated:
            self.login["password"].setText(dialog.generated)

    def _add_custom_row(
        self,
        label: str = "",
        value: str = "",
        concealed: bool = False,
    ) -> None:
        row = QFrame()
        row.setObjectName("SubCard")
        layout = QVBoxLayout(row)
        layout.setContentsMargins(10, 8, 10, 8)
        layout.setSpacing(6)
        top = QHBoxLayout()
        top.setSpacing(8)
        label_edit = QLineEdit(label)
        label_edit.setPlaceholderText("Label")
        label_edit.setMaxLength(64)
        value_edit = QLineEdit(value)
        value_edit.setPlaceholderText("Value")
        top.addWidget(label_edit, 1)
        top.addWidget(value_edit, 2)
        remove = IconButton("trash", "Remove custom field", size=16)
        top.addWidget(remove)
        layout.addLayout(top)
        bottom = QHBoxLayout()
        flag = QCheckBox("Conceal value (masked, revealed on request)")
        flag.setChecked(concealed)
        bottom.addWidget(flag)
        bottom.addStretch(1)
        layout.addLayout(bottom)
        self.custom_layout.addWidget(row)
        entry: dict[str, Any] = {
            "row": row,
            "label": label_edit,
            "value": value_edit,
            "concealed": flag,
        }
        self._custom_rows.append(entry)

        def _remove() -> None:
            if entry in self._custom_rows:
                self._custom_rows.remove(entry)
            row.setParent(None)
            row.deleteLater()

        remove.clicked.connect(lambda _checked=False: _remove())

    def _scan_qr(self, controls: dict[str, Any]) -> None:
        self._clear_error()
        path, _selected = QFileDialog.getOpenFileName(
            self,
            "Choose a QR code image",
            "",
            "QR images (*.png *.jpg *.jpeg *.bmp *.webp)",
        )
        if not path:
            return
        try:
            config = parse_totp_qr(path)
        except Exception as exc:
            self._show_error(error_message(exc))
            return
        self._fill_totp(controls, config)
        if controls is self.login["totp"]:
            self.totp_enabled.setChecked(True)
        self._show_error("QR code read. Review the details and save the item.")

    @staticmethod
    def _fill_totp(controls: dict[str, Any], config: TotpConfig) -> None:
        controls["issuer"].setText(config.issuer)
        controls["account"].setText(config.account)
        controls["secret"].setText(config.secret)
        index = controls["algorithm"].findData(config.algorithm)
        if index >= 0:
            controls["algorithm"].setCurrentIndex(index)
        controls["digits"].setValue(config.digits)
        controls["period"].setValue(config.period)

    def _on_type_changed(self, _index: int = -1) -> None:
        rec_type = self.type_combo.currentData() or "login"
        for key, widget in self.sections.items():
            widget.setVisible(key == rec_type)
        self.notes_box.setVisible(rec_type != "note")
        self._clear_error()

    def _populate(self, record: VaultRecord) -> None:
        assert self.original is not None
        self.type_combo.setEnabled(False)
        index = self.type_combo.findData(record.type)
        if index >= 0:
            self.type_combo.setCurrentIndex(index)
        self.title_edit.setText(record.title)
        self.tags_edit.setText(", ".join(record.tags))
        self.favorite_check.setChecked(record.favorite)
        self.notes_edit.setPlainText(record.notes)
        for field in record.custom_fields:
            self._add_custom_row(field.label, field.value, field.concealed)
        if record.type == "login":
            self.login["username"].setText(record.username)
            self.login["password"].setText(record.password)
            self.login["url"].setText(record.url)
            if record.totp is not None:
                self.totp_enabled.setChecked(True)
                self._fill_totp(self.login["totp"], record.totp)
        elif record.type == "note":
            self.note_body.setPlainText(record.body)
        elif record.type == "card":
            self.card["cardholder"].setText(record.cardholder)
            self.card["number"].setText(record.card_number)
            self.card["expiry"].setText(record.card_expiry)
            self.card["cvv"].setText(record.card_cvv)
        elif record.type == "identity":
            self.identity["full_name"].setText(record.full_name)
            self.identity["email"].setText(record.email)
            self.identity["phone"].setText(record.phone)
            self.identity["address"].setPlainText(record.address)
            self.identity["dob"].setText(record.date_of_birth)
            self.identity["id_number"].setText(record.id_number)
        elif record.type == "totp" and record.totp is not None:
            self._fill_totp(self.totp, record.totp)
        self._update_body_counter()

    def _show_error(self, message: str) -> None:
        self.error_label.setText(message)
        self.error_label.setVisible(bool(message))

    def _clear_error(self) -> None:
        self.error_label.clear()
        self.error_label.setVisible(False)

    def _error(self, message: str) -> None:
        self._show_error(message)
        self.error_label.setFocus()

    def _read_totp(self, controls: dict[str, Any]) -> TotpConfig:
        return TotpConfig(
            secret=controls["secret"].text(),
            issuer=controls["issuer"].text(),
            account=controls["account"].text(),
            algorithm=controls["algorithm"].currentData(),
            digits=int(controls["digits"].value()),
            period=int(controls["period"].value()),
        )

    def _collect(self) -> VaultRecord:
        rec_type = str(self.type_combo.currentData() or "login")
        data: dict[str, Any] = {
            "title": self.title_edit.text(),
            "tags": [part.strip() for part in self.tags_edit.text().split(",") if part.strip()],
            "favorite": self.favorite_check.isChecked(),
            "notes": "" if rec_type == "note" else self.notes_edit.toPlainText(),
            "type": rec_type,
        }
        if self.original is not None:
            data["id"] = self.original.id
            data["created_at"] = self.original.created_at
            data["updated_at"] = utc_now()
        else:
            now = utc_now()
            data["id"] = str(uuid.uuid4())
            data["created_at"] = now
            data["updated_at"] = now

        if rec_type == "login":
            data.update(
                username=self.login["username"].text(),
                password=self.login["password"].text(),
                url=self.login["url"].text(),
                totp=None,
            )
            if self.totp_enabled.isChecked():
                config = self._read_totp(self.login["totp"])
                generate_totp(config)
                data["totp"] = config
        elif rec_type == "note":
            data["body"] = self.note_body.toPlainText()
        elif rec_type == "card":
            data.update(
                cardholder=self.card["cardholder"].text(),
                card_number=self.card["number"].text(),
                card_expiry=self.card["expiry"].text(),
                card_cvv=self.card["cvv"].text(),
            )
        elif rec_type == "identity":
            data.update(
                full_name=self.identity["full_name"].text(),
                email=self.identity["email"].text(),
                phone=self.identity["phone"].text(),
                address=self.identity["address"].toPlainText(),
                date_of_birth=self.identity["dob"].text(),
                id_number=self.identity["id_number"].text(),
            )
        elif rec_type == "totp":
            config = self._read_totp(self.totp)
            generate_totp(config)
            data["totp"] = config

        custom: list[CustomField] = []
        for entry in self._custom_rows:
            label_text = entry["label"].text().strip()
            value_text = entry["value"].text()
            if not label_text and not value_text:
                continue
            if not label_text:
                raise ValueError("Add a label for each custom field.")
            custom.append(
                CustomField(
                    label=label_text,
                    value=value_text,
                    concealed=entry["concealed"].isChecked(),
                )
            )
        data["custom_fields"] = custom
        return VaultRecord.model_validate(data)

    def _submit(self) -> None:
        self._clear_error()
        try:
            record = self._collect()
        except PydanticValidationError as exc:
            self._error(_safe_pydantic_message(exc))
            return
        except ValueError as exc:
            self._error(str(exc))
            return
        except CipherNestError as exc:
            self._error(error_message(exc))
            return
        try:
            self.on_submit(record)
        except PydanticValidationError as exc:
            self._error(_safe_pydantic_message(exc))
            return
        except Exception as exc:
            self._error(error_message(exc))
            return
        self.saved_record = record
        self.accept()
