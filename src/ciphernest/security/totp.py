"""RFC 6238 TOTP, otpauth URI handling, and local QR image decoding/rendering."""

from __future__ import annotations

import hashlib
import hmac
import time
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Literal, cast
from urllib.parse import parse_qsl, quote, urlencode, urlsplit

import qrcode
import zxingcpp
from pydantic import ValidationError as PydanticValidationError
from PySide6.QtCore import QBuffer, QIODevice
from PySide6.QtGui import QImage, QImageReader
from qrcode.image.svg import SvgPathImage

from ciphernest.core.constants import (
    MAX_QR_IMAGE_BYTES,
    MAX_QR_IMAGE_PIXELS,
    MAX_QR_IMAGE_SIDE,
)
from ciphernest.core.errors import FormatError
from ciphernest.models.totp import TotpConfig
from ciphernest.security.encoding import decode_base32_secret

_ALGORITHMS: dict[str, Any] = {
    "SHA1": hashlib.sha1,
    "SHA256": hashlib.sha256,
    "SHA512": hashlib.sha512,
}
_ALLOWED_FORMATS = {"PNG", "JPEG", "BMP", "WEBP"}
_ALLOWED_URI_PARAMS = {"secret", "issuer", "algorithm", "digits", "period"}
_MAX_URI_LENGTH = 4096


@dataclass(frozen=True)
class TotpCode:
    """One generated TOTP code and its validity window."""

    code: str
    remaining_seconds: float
    period: int
    progress: float
    counter: int


def generate_totp(config: TotpConfig, *, at: datetime | float | int | None = None) -> TotpCode:
    """Generate an RFC 6238 TOTP code for the given time (default: now)."""
    if at is None:
        timestamp = time.time()
    elif isinstance(at, datetime):
        timestamp = at.timestamp()
    else:
        timestamp = float(at)
    if timestamp < 0:
        raise ValueError("Timestamp must be non-negative.")
    period = config.period
    counter = int(timestamp // period)
    digestmod = _ALGORITHMS[config.algorithm]
    key = decode_base32_secret(config.secret)
    digest = hmac.new(key, counter.to_bytes(8, "big"), digestmod).digest()
    offset = digest[-1] & 0x0F
    binary = (
        ((digest[offset] & 0x7F) << 24)
        | (digest[offset + 1] << 16)
        | (digest[offset + 2] << 8)
        | digest[offset + 3]
    )
    code = str(binary % (10**config.digits)).zfill(config.digits)
    remaining = period - (timestamp % period)
    if remaining <= 0:
        remaining = float(period)
    return TotpCode(
        code=code,
        remaining_seconds=remaining,
        period=period,
        progress=min(1.0, max(0.0, remaining / period)),
        counter=counter,
    )


def build_otpauth_uri(config: TotpConfig) -> str:
    """Build a standard ``otpauth://totp/`` URI from a config."""
    label = config.account or config.issuer or "CipherNest"
    if config.issuer and config.account:
        label = f"{config.issuer}:{config.account}"
    elif config.issuer:
        label = config.issuer
    params: dict[str, str] = {"secret": config.secret}
    if config.issuer:
        params["issuer"] = config.issuer
    params["algorithm"] = config.algorithm
    params["digits"] = str(config.digits)
    params["period"] = str(config.period)
    return f"otpauth://totp/{quote(label, safe='')}?{urlencode(params)}"


def parse_otpauth_uri(uri: str) -> TotpConfig:
    """Parse and strictly validate a TOTP otpauth URI (HOTP and other schemes rejected)."""
    if not isinstance(uri, str) or not uri or len(uri) > _MAX_URI_LENGTH:
        raise FormatError("QR code does not contain a valid TOTP entry.")
    try:
        parts = urlsplit(uri.strip())
    except ValueError as exc:
        raise FormatError("QR code does not contain a valid TOTP entry.") from exc
    if parts.scheme.lower() != "otpauth" or parts.netloc.lower() != "totp":
        raise FormatError("Only otpauth://totp/ entries are supported.")
    if parts.username is not None or parts.password is not None or parts.port is not None:
        raise FormatError("QR code does not contain a valid TOTP entry.")
    if parts.fragment:
        raise FormatError("QR code does not contain a valid TOTP entry.")
    try:
        pairs = parse_qsl(
            parts.query,
            keep_blank_values=True,
            strict_parsing=True,
            max_num_fields=20,
        )
    except ValueError as exc:
        raise FormatError("QR code does not contain a valid TOTP entry.") from exc
    params: dict[str, str] = {}
    for key, value in pairs:
        lowered = key.lower()
        if lowered in params:
            raise FormatError("QR code does not contain a valid TOTP entry.")
        params[lowered] = value
    if set(params) - _ALLOWED_URI_PARAMS or "secret" not in params:
        raise FormatError("QR code does not contain a valid TOTP entry.")

    from urllib.parse import unquote

    label = unquote(parts.path.lstrip("/")).strip()
    if len(label) > 300:
        raise FormatError("QR code does not contain a valid TOTP entry.")
    label_issuer = ""
    label_account = label
    if ":" in label:
        prefix, _, rest = label.partition(":")
        label_issuer = prefix.strip()
        label_account = rest.strip()
    issuer = params.get("issuer", "").strip() or label_issuer
    algorithm = params.get("algorithm", "SHA1").strip().upper().replace("-", "")
    if algorithm not in _ALGORITHMS:
        raise FormatError("QR code uses an unsupported TOTP algorithm.")
    digits_text = params.get("digits", "6").strip()
    period_text = params.get("period", "30").strip()
    if not digits_text.isdigit() or not period_text.isdigit():
        raise FormatError("QR code does not contain a valid TOTP entry.")
    try:
        return TotpConfig(
            secret=params["secret"],
            issuer=issuer,
            account=label_account[:200],
            algorithm=cast("Literal['SHA1', 'SHA256', 'SHA512']", algorithm),
            digits=int(digits_text),
            period=int(period_text),
        )
    except PydanticValidationError as exc:
        raise FormatError("QR code does not contain a valid TOTP entry.") from exc


def render_otpauth_svg(config: TotpConfig) -> bytes:
    """Render a QR SVG (bytes) for an otpauth URI, for display/export inside the app."""
    uri = build_otpauth_uri(config)
    qr = qrcode.QRCode(
        version=None,
        error_correction=qrcode.constants.ERROR_CORRECT_M,
        box_size=10,
        border=2,
        image_factory=SvgPathImage,
    )
    qr.add_data(uri)
    qr.make(fit=True)
    image = qr.make_image()
    data = image.to_string()
    return data if isinstance(data, bytes) else data.encode("utf-8")


def _read_image_bytes(source: bytes | str | Path) -> bytes:
    if isinstance(source, (bytes, bytearray)):
        data = bytes(source)
    else:
        path = Path(source)
        try:
            if not path.is_file():
                raise FormatError("QR image file was not found.")
            if path.stat().st_size > MAX_QR_IMAGE_BYTES:
                raise FormatError("QR image is too large (maximum 5 MiB).")
            data = path.read_bytes()
        except OSError as exc:
            raise FormatError("QR image could not be read.") from exc
    if len(data) > MAX_QR_IMAGE_BYTES:
        raise FormatError("QR image is too large (maximum 5 MiB).")
    if not data:
        raise FormatError("QR image is empty.")
    return data


def decode_qr_image(source: bytes | str | Path) -> str:
    """Decode the first QR code from a bounded PNG/JPEG/BMP/WEBP image.

    Image parsing uses Qt's codec plugins (not Pillow): the content format is sniffed from
    bytes, only the four allowlisted formats are accepted, and dimensions are validated
    before the pixels are decoded. The RGB buffer is handed to zxing-cpp as a shaped view.
    """
    data = _read_image_bytes(source)
    buffer = QBuffer()
    buffer.setData(data)
    if not buffer.open(QIODevice.OpenModeFlag.ReadOnly):
        raise FormatError("QR image could not be read.")
    try:
        reader = QImageReader(buffer)
        reader.setDecideFormatFromContent(True)
        fmt = memoryview(reader.format().data()).tobytes().decode("ascii", errors="ignore").upper()
        if fmt not in _ALLOWED_FORMATS:
            raise FormatError("Unsupported QR image format.")
        size = reader.size()
        width, height = size.width(), size.height()
        if width <= 0 or height <= 0:
            raise FormatError("QR image has invalid dimensions.")
        if width > MAX_QR_IMAGE_SIDE or height > MAX_QR_IMAGE_SIDE:
            raise FormatError("QR image dimensions are too large.")
        if width * height > MAX_QR_IMAGE_PIXELS:
            raise FormatError("QR image has too many pixels.")
        # QImageReader has its own allocation limit (256 MiB by default), above our pixel cap.
        image = reader.read()
    finally:
        buffer.close()
    if image.isNull():
        raise FormatError("QR image could not be read.")
    if image.width() != width or image.height() != height:
        raise FormatError("QR image has invalid dimensions.")

    rgb = image.convertToFormat(QImage.Format.Format_RGB888)
    if rgb.isNull():
        raise FormatError("QR image could not be read.")
    strided = memoryview(rgb.constBits())
    stride = rgb.bytesPerLine()
    packed: bytes | None = None
    if stride == width * 3:
        pixels = strided[: stride * height].cast("B", shape=(height, width, 3))
    else:
        # QImage aligns rows to 4 bytes; repack tightly for the decoder.
        packed = b"".join(strided[y * stride : y * stride + width * 3] for y in range(height))
        pixels = memoryview(packed).cast("B", shape=(height, width, 3))
    try:
        result = zxingcpp.read_barcode(pixels, formats=zxingcpp.BarcodeFormat.QRCode)
    except Exception as exc:
        raise FormatError("QR image could not be processed.") from exc
    finally:
        pixels.release()
    if result is None or not getattr(result, "text", None):
        raise FormatError("No QR code was found in the image.")
    text = str(result.text)
    if len(text) > _MAX_URI_LENGTH:
        raise FormatError("QR code content is too large.")
    return text


def parse_totp_qr(source: bytes | str | Path) -> TotpConfig:
    """Decode a QR image and parse its otpauth TOTP URI."""
    return parse_otpauth_uri(decode_qr_image(source))
