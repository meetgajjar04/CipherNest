"""Password and passphrase generator page with live entropy and strength feedback."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QButtonGroup,
    QCheckBox,
    QFrame,
    QHBoxLayout,
    QLineEdit,
    QPushButton,
    QScrollArea,
    QSlider,
    QSpinBox,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from ciphernest.core.errors import CipherNestError
from ciphernest.security.generator import (
    AMBIGUOUS,
    MAX_PASSWORD_LENGTH,
    MAX_WORD_COUNT,
    MIN_PASSWORD_LENGTH,
    MIN_WORD_COUNT,
    GeneratedSecret,
    generate_passphrase,
    generate_password,
)
from ciphernest.security.strength import estimate_strength
from ciphernest.ui.components import (
    Card,
    StrengthMeter,
    ToggleSwitch,
    make_button,
    make_combo,
    make_label,
)
from ciphernest.ui.themes import current_tokens, mono_font
from ciphernest.ui.worker import error_message


def _setting_row(title: str, description: str, control: QWidget) -> QFrame:
    frame = QFrame()
    frame.setObjectName("SubCard")
    row = QHBoxLayout(frame)
    row.setContentsMargins(14, 10, 14, 10)
    row.setSpacing(12)
    col = QVBoxLayout()
    col.setSpacing(1)
    col.addWidget(make_label(title, "value"))
    col.addWidget(make_label(description, "muted", wrap=True))
    row.addLayout(col, 1)
    row.addWidget(control, 0, Qt.AlignmentFlag.AlignVCenter)
    return frame


def _slider_spin(
    minimum: int, maximum: int, value: int, *, suffix: str = ""
) -> tuple[QSlider, QSpinBox]:
    slider = QSlider(Qt.Orientation.Horizontal)
    slider.setRange(minimum, maximum)
    slider.setValue(value)
    slider.setMinimumWidth(180)
    spin = QSpinBox()
    spin.setRange(minimum, maximum)
    spin.setValue(value)
    if suffix:
        spin.setSuffix(suffix)
    slider.valueChanged.connect(spin.setValue)
    spin.valueChanged.connect(slider.setValue)
    return slider, spin


class GeneratorPage(QWidget):
    """Generate random passwords and EFF-wordlist passphrases entirely offline."""

    def __init__(
        self,
        *,
        copy_secret: Callable[[str, str], None],
        toast: Callable[..., None] | None = None,
    ) -> None:
        super().__init__()
        self.copy_secret = copy_secret
        self.toast = toast
        self.mode = "password"
        self.current_value = ""
        self.current_entropy = 0.0
        self._build_ui()
        self._regenerate()

    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(0, 0, 0, 0)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        host = QWidget()
        layout = QVBoxLayout(host)
        layout.setContentsMargins(28, 10, 18, 24)
        layout.setSpacing(16)
        scroll.setWidget(host)
        root.addWidget(scroll)

        layout.addWidget(
            make_label(
                "Create strong, unique secrets locally using the operating system's secure "
                "random source. Nothing is sent anywhere and nothing is saved automatically.",
                "body",
                wrap=True,
            )
        )

        mode_row = QHBoxLayout()
        mode_row.setSpacing(0)
        seg = QFrame()
        seg.setObjectName("SubCard")
        seg.setStyleSheet(
            f"QFrame#SubCard {{ background: {current_tokens()['elevated']}; border-radius: 12px; }}"
        )
        seg_layout = QHBoxLayout(seg)
        seg_layout.setContentsMargins(4, 4, 4, 4)
        seg_layout.setSpacing(4)
        self._mode_group = QButtonGroup(self)
        self._mode_group.setExclusive(True)
        self.password_mode_button = QPushButton("Password")
        self.passphrase_mode_button = QPushButton("Passphrase")
        for index, button in enumerate((self.password_mode_button, self.passphrase_mode_button)):
            button.setProperty("variant", "segment")
            button.setCheckable(True)
            button.setCursor(Qt.CursorShape.PointingHandCursor)
            button.setChecked(index == 0)
            button.setMinimumWidth(150)
            button.clicked.connect(
                lambda _checked=False, m=index: self.set_mode(
                    "password" if m == 0 else "passphrase"
                )
            )
            self._mode_group.addButton(button)
            seg_layout.addWidget(button)
        mode_row.addWidget(seg)
        mode_row.addStretch(1)
        layout.addLayout(mode_row)

        # Output card
        output_card = Card(margins=(20, 18, 20, 18), spacing=10)
        header = QHBoxLayout()
        header.addWidget(make_label("GENERATED SECRET", "sectionTitle"))
        header.addStretch(1)
        header.addWidget(make_label("Shown only in this window", "caption"))
        output_card.body.addLayout(header)
        self.output_label = make_label("", "value", wrap=True, selectable=True)
        self.output_label.setFont(mono_font(17.0))
        self.output_label.setMinimumHeight(64)
        self.output_label.setAlignment(Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft)
        self.output_label.setStyleSheet(
            f"background: {current_tokens()['input']}; border: 1px solid "
            f"{current_tokens()['input_border']}; border-radius: 10px; padding: 14px;"
        )
        self.output_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        output_card.body.addWidget(self.output_label)
        self.entropy_label = make_label("", "muted", wrap=True)
        output_card.body.addWidget(self.entropy_label)
        meter_row = QHBoxLayout()
        meter_row.addWidget(make_label("Estimated strength", "fieldLabel"))
        meter_row.addStretch(1)
        output_card.body.addLayout(meter_row)
        self.meter = StrengthMeter()
        output_card.body.addWidget(self.meter)
        self.error_label = make_label("", "error", wrap=True)
        self.error_label.setVisible(False)
        output_card.body.addWidget(self.error_label)
        buttons = QHBoxLayout()
        buttons.setSpacing(10)
        self.copy_button = make_button(
            "Copy", variant="primary", icon_name="copy", on_click=self._copy
        )
        self.copy_button.setMinimumHeight(40)
        self.copy_button.setMinimumWidth(120)
        buttons.addWidget(self.copy_button)
        buttons.addWidget(
            make_button(
                "Regenerate", variant="ghost", icon_name="refresh", on_click=self._regenerate
            )
        )
        buttons.addStretch(1)
        output_card.body.addLayout(buttons)
        layout.addWidget(output_card)

        # Options
        options_card = Card(margins=(20, 16, 20, 18), spacing=10)
        options_card.body.addWidget(make_label("OPTIONS", "sectionTitle"))
        self.stack = QStackedWidget()
        self.stack.addWidget(self._build_password_options())
        self.stack.addWidget(self._build_passphrase_options())
        options_card.body.addWidget(self.stack)
        layout.addWidget(options_card)
        layout.addStretch(1)

    # ------------------------------------------------------------------ password options
    def _build_password_options(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(10)

        length_box = QFrame()
        length_box.setObjectName("SubCard")
        lb = QHBoxLayout(length_box)
        lb.setContentsMargins(14, 10, 14, 10)
        lb.setSpacing(12)
        lb.addWidget(make_label("Length", "value"))
        self.password_slider, self.password_spin = _slider_spin(
            MIN_PASSWORD_LENGTH, MAX_PASSWORD_LENGTH, 20
        )
        lb.addWidget(self.password_slider, 1)
        lb.addWidget(self.password_spin)
        layout.addWidget(length_box)
        self.password_spin.valueChanged.connect(self._regenerate)

        classes = QHBoxLayout()
        classes.setSpacing(12)
        self.opt_upper = QCheckBox("Uppercase A-Z")
        self.opt_lower = QCheckBox("Lowercase a-z")
        self.opt_digits = QCheckBox("Numbers 0-9")
        self.opt_symbols = QCheckBox("Symbols")
        for box in (self.opt_upper, self.opt_lower, self.opt_digits, self.opt_symbols):
            box.setChecked(True)
            box.toggled.connect(self._regenerate)
            classes.addWidget(box)
        classes.addStretch(1)
        layout.addLayout(classes)

        self.opt_ambiguous = ToggleSwitch()
        self.opt_ambiguous.setAccessibleName("Exclude ambiguous characters")
        self.opt_ambiguous.toggled.connect(self._regenerate)
        layout.addWidget(
            _setting_row(
                "Exclude ambiguous characters",
                "Avoids characters that are easy to confuse: 0 O 1 l I |",
                self.opt_ambiguous,
            )
        )

        custom_row = QFrame()
        custom_row.setObjectName("SubCard")
        cr = QHBoxLayout(custom_row)
        cr.setContentsMargins(14, 10, 14, 10)
        cr.setSpacing(12)
        col = QVBoxLayout()
        col.setSpacing(1)
        col.addWidget(make_label("Custom characters", "value"))
        col.addWidget(
            make_label(
                "Optional extra characters to include in the pool (for example @#%).",
                "muted",
                wrap=True,
            )
        )
        cr.addLayout(col, 1)
        self.custom_chars = QLineEdit()
        self.custom_chars.setPlaceholderText("Optional")
        self.custom_chars.setMaxLength(64)
        self.custom_chars.setMaximumWidth(190)
        self.custom_chars.textChanged.connect(self._regenerate)
        cr.addWidget(self.custom_chars)
        layout.addWidget(custom_row)
        return page

    # ------------------------------------------------------------------ passphrase options
    def _build_passphrase_options(self) -> QWidget:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(10)

        words_box = QFrame()
        words_box.setObjectName("SubCard")
        wb = QHBoxLayout(words_box)
        wb.setContentsMargins(14, 10, 14, 10)
        wb.setSpacing(12)
        wb.addWidget(make_label("Words", "value"))
        self.words_slider, self.words_spin = _slider_spin(MIN_WORD_COUNT, MAX_WORD_COUNT, 5)
        wb.addWidget(self.words_slider, 1)
        wb.addWidget(self.words_spin)
        layout.addWidget(words_box)
        self.words_spin.valueChanged.connect(self._regenerate)

        sep_box = QFrame()
        sep_box.setObjectName("SubCard")
        sb = QHBoxLayout(sep_box)
        sb.setContentsMargins(14, 10, 14, 10)
        sb.setSpacing(12)
        col = QVBoxLayout()
        col.setSpacing(1)
        col.addWidget(make_label("Separator", "value"))
        col.addWidget(make_label("Placed between each word.", "muted"))
        sb.addLayout(col, 1)
        self.separator_combo = make_combo(
            [
                ("Hyphen  -", "-"),
                ("Dot  .", "."),
                ("Underscore  _", "_"),
                ("Space", " "),
                ("Custom", "custom"),
            ],
            current="-",
        )
        self.separator_combo.setMinimumWidth(140)
        sb.addWidget(self.separator_combo)
        self.custom_separator = QLineEdit()
        self.custom_separator.setPlaceholderText("1–3 chars")
        self.custom_separator.setMaxLength(3)
        self.custom_separator.setMaximumWidth(90)
        self.custom_separator.setVisible(False)
        sb.addWidget(self.custom_separator)
        layout.addWidget(sep_box)
        self.separator_combo.currentIndexChanged.connect(self._separator_changed)
        self.custom_separator.textChanged.connect(self._regenerate)

        self.opt_capitalize = ToggleSwitch()
        self.opt_capitalize.setAccessibleName("Capitalize words")
        self.opt_capitalize.setChecked(True)
        self.opt_capitalize.toggled.connect(self._regenerate)
        layout.addWidget(
            _setting_row(
                "Capitalize words", "Start each word with a capital letter.", self.opt_capitalize
            )
        )

        self.opt_number = ToggleSwitch()
        self.opt_number.setAccessibleName("Include a number")
        self.opt_number.setChecked(True)
        self.opt_number.toggled.connect(self._regenerate)
        layout.addWidget(
            _setting_row("Include a number", "Append a random digit to one word.", self.opt_number)
        )
        layout.addWidget(
            make_label(
                "Words come from the bundled EFF large wordlist (7,776 words, CC BY 3.0 US).",
                "caption",
                wrap=True,
            )
        )
        return page

    def _separator_changed(self) -> None:
        custom = self.separator_combo.currentData() == "custom"
        self.custom_separator.setVisible(custom)
        self._regenerate()

    # ------------------------------------------------------------------ generation
    def set_mode(self, mode: str) -> None:
        if mode not in ("password", "passphrase"):
            return
        self.mode = mode
        self.stack.setCurrentIndex(0 if mode == "password" else 1)
        self.password_mode_button.setChecked(mode == "password")
        self.passphrase_mode_button.setChecked(mode == "passphrase")
        self._regenerate()

    def _separator(self) -> str:
        value = self.separator_combo.currentData()
        if value == "custom":
            return self.custom_separator.text()
        return str(value)

    def _regenerate(self, *_args: Any) -> None:
        try:
            if self.mode == "password":
                exclude = AMBIGUOUS if self.opt_ambiguous.isChecked() else ""
                secret: GeneratedSecret = generate_password(
                    int(self.password_spin.value()),
                    use_upper=self.opt_upper.isChecked(),
                    use_lower=self.opt_lower.isChecked(),
                    use_digits=self.opt_digits.isChecked(),
                    use_symbols=self.opt_symbols.isChecked(),
                    exclude_chars=exclude,
                    custom_chars=self.custom_chars.text(),
                )
                kind_label = "Generated password"
            else:
                secret = generate_passphrase(
                    int(self.words_spin.value()),
                    separator=self._separator(),
                    capitalize=self.opt_capitalize.isChecked(),
                    include_number=self.opt_number.isChecked(),
                )
                kind_label = "Generated passphrase"
        except CipherNestError as exc:
            self.current_value = ""
            self.current_entropy = 0.0
            self.output_label.setText("—")
            self.entropy_label.setText("Adjust the options to generate a secret.")
            self.meter.set_strength(None)
            self.error_label.setText(error_message(exc))
            self.error_label.setVisible(True)
            self.copy_button.setEnabled(False)
            return
        self.error_label.setVisible(False)
        self.current_value = secret.value
        self.current_entropy = secret.entropy_bits
        self.output_label.setText(secret.value)
        self.copy_button.setEnabled(True)
        strength = estimate_strength(secret.value)
        self.meter.set_strength(strength)
        extra = f" · {secret.word_count} words" if secret.kind == "passphrase" else ""
        self.entropy_label.setText(
            f"≈ {secret.entropy_bits:.1f} bits of entropy from the generator{extra} · "
            f"zxcvbn rates this {strength.label.lower()} (offline cracking estimate: "
            f"{strength.crack_time_text})."
        )
        self._last_kind_label = kind_label

    def _copy(self) -> None:
        if not self.current_value:
            return
        kind = getattr(self, "_last_kind_label", "Generated secret")
        self.copy_secret(self.current_value, kind)
