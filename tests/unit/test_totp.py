"""TOTP, otpauth URI, QR rendering/decoding, and Base32 encoding tests."""

from __future__ import annotations

import struct
import zlib

import pytest
import qrcode
from pydantic import ValidationError as PydanticValidationError

from ciphernest.core.errors import FormatError
from ciphernest.models.totp import TotpConfig
from ciphernest.security.encoding import decode_base32_secret, normalize_base32_secret
from ciphernest.security.totp import (
    build_otpauth_uri,
    decode_qr_image,
    generate_totp,
    parse_otpauth_uri,
    parse_totp_qr,
    render_otpauth_svg,
)

# RFC 6238 Appendix B test secret: ASCII "12345678901234567890".
RFC_SECRET = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"


def _encode_png(width: int, rows: list[bytes]) -> bytes:
    """Encode 8-bit RGB rows as a PNG without any image library."""

    def chunk(kind: bytes, payload: bytes) -> bytes:
        crc = zlib.crc32(kind + payload) & 0xFFFFFFFF
        return struct.pack(">I", len(payload)) + kind + payload + struct.pack(">I", crc)

    header = struct.pack(">IIBBBBB", width, len(rows), 8, 2, 0, 0, 0)
    raw = b"".join(b"\x00" + row for row in rows)
    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", header)
        + chunk(b"IDAT", zlib.compress(raw))
        + chunk(b"IEND", b"")
    )


def _qr_matrix_png(matrix: list[list[bool]], *, scale: int = 6) -> bytes:
    dark = b"\x00\x00\x00"
    light = b"\xff\xff\xff"
    rows: list[bytes] = []
    for row in matrix:
        line = b"".join((dark if cell else light) * scale for cell in row)
        rows.extend([line] * scale)
    return _encode_png(len(rows[0]) // 3, rows)


class TestEncoding:
    def test_normalization(self) -> None:
        assert normalize_base32_secret("gezd gnbv-gy3t qojq") == "GEZDGNBVGY3TQOJQ"
        with pytest.raises(ValueError):
            normalize_base32_secret("not base32!!")
        with pytest.raises(ValueError):
            normalize_base32_secret("")

    def test_decode_and_length_bounds(self) -> None:
        assert decode_base32_secret(RFC_SECRET) == b"12345678901234567890"
        with pytest.raises(ValueError):
            decode_base32_secret("A" * 8)  # too short (< 10 bytes)
        with pytest.raises(ValueError):
            decode_base32_secret("A" * 400)  # too long


class TestTotpConfig:
    def test_defaults_and_normalization(self) -> None:
        config = TotpConfig(secret="jbsw y3dp ehpk 3pxp")
        assert config.secret == "JBSWY3DPEHPK3PXP"
        assert config.algorithm == "SHA1"
        assert config.digits == 6
        assert config.period == 30

    def test_rejects_invalid_values(self) -> None:
        with pytest.raises(PydanticValidationError):
            TotpConfig(secret="INVALID!")
        with pytest.raises(PydanticValidationError):
            TotpConfig(secret="JBSWY3DPEHPK3PXP", digits=9)
        with pytest.raises(PydanticValidationError):
            TotpConfig(secret="JBSWY3DPEHPK3PXP", period=5)
        with pytest.raises(PydanticValidationError):
            TotpConfig(secret="JBSWY3DPEHPK3PXP", algorithm="MD5")
        with pytest.raises(PydanticValidationError):
            TotpConfig(secret="JBSWY3DPEHPK3PXP", issuer="bad\x00issuer")


class TestTotpVectors:
    @pytest.mark.parametrize(
        ("timestamp", "expected"),
        [
            (59, "94287082"),
            (1111111109, "07081804"),
            (1111111111, "14050471"),
            (1234567890, "89005924"),
            (2000000000, "69279037"),
            (20000000000, "65353130"),
        ],
    )
    def test_rfc6238_sha1_vectors(self, timestamp: int, expected: str) -> None:
        config = TotpConfig(secret=RFC_SECRET, digits=8, algorithm="SHA1")
        code = generate_totp(config, at=timestamp)
        assert code.code == expected
        assert code.counter == timestamp // 30
        assert 0 < code.remaining_seconds <= 30
        assert 0 <= code.progress <= 1

    def test_different_algorithms_differ(self) -> None:
        at = 1700000000
        sha1 = generate_totp(TotpConfig(secret=RFC_SECRET, digits=8, algorithm="SHA1"), at=at)
        sha256 = generate_totp(TotpConfig(secret=RFC_SECRET, digits=8, algorithm="SHA256"), at=at)
        sha512 = generate_totp(TotpConfig(secret=RFC_SECRET, digits=8, algorithm="SHA512"), at=at)
        assert len({sha1.code, sha256.code, sha512.code}) == 3

    def test_negative_timestamp_rejected(self) -> None:
        config = TotpConfig(secret=RFC_SECRET, digits=8)
        with pytest.raises(ValueError):
            generate_totp(config, at=-1)


class TestOtpauthUri:
    def test_build_and_parse_round_trip(self) -> None:
        config = TotpConfig(
            secret=RFC_SECRET,
            issuer="Example Corp",
            account="alice@example.com",
            digits=8,
            period=60,
            algorithm="SHA256",
        )
        uri = build_otpauth_uri(config)
        assert uri.startswith("otpauth://totp/")
        parsed = parse_otpauth_uri(uri)
        assert parsed == config

    def test_issuer_from_label(self) -> None:
        uri = f"otpauth://totp/GitHub:octocat?secret={RFC_SECRET}&digits=6&period=30"
        parsed = parse_otpauth_uri(uri)
        assert parsed.issuer == "GitHub"
        assert parsed.account == "octocat"

    @pytest.mark.parametrize(
        "uri",
        [
            "",
            "https://example.com",
            f"otpauth://hotp/x?secret={RFC_SECRET}&counter=1",
            f"otpauth://totp/x?secret={RFC_SECRET}&extra=1",
            f"otpauth://totp/x?secret={RFC_SECRET}&secret={RFC_SECRET}",
            "otpauth://totp/x?issuer=NoSecret",
            f"otpauth://totp/x?secret={RFC_SECRET}&digits=6x",
            f"otpauth://totp/x?secret={RFC_SECRET}&algorithm=MD5",
            f"otpauth://totp/x?secret={RFC_SECRET}#frag",
            "otpauth://user:pass@totp/x?secret=" + RFC_SECRET,
            f"otpauth://totp/x?secret={RFC_SECRET}&password=hunter2",
            "otpauth://totp/" + "a" * 5000 + f"?secret={RFC_SECRET}",
            "otpauth://totp/x?secret=INVALID!!",
        ],
    )
    def test_malicious_or_invalid_uris_rejected(self, uri: str) -> None:
        with pytest.raises(FormatError):
            parse_otpauth_uri(uri)


class TestQr:
    def _qr_png(self, text: str) -> bytes:
        qr = qrcode.QRCode(error_correction=qrcode.constants.ERROR_CORRECT_M, border=4)
        qr.add_data(text)
        qr.make(fit=True)
        return _qr_matrix_png(qr.get_matrix())

    def test_svg_render_contains_svg(self) -> None:
        config = TotpConfig(secret=RFC_SECRET, issuer="CipherNest", account="demo")
        svg = render_otpauth_svg(config)
        assert isinstance(svg, bytes)
        assert b"<svg" in svg

    def test_qr_png_round_trip(self) -> None:
        config = TotpConfig(secret=RFC_SECRET, issuer="CipherNest", account="demo")
        uri = build_otpauth_uri(config)
        png = self._qr_png(uri)
        assert decode_qr_image(png) == uri
        assert parse_totp_qr(png) == config

    def test_qr_from_file(self, tmp_path) -> None:
        config = TotpConfig(secret=RFC_SECRET, issuer="CipherNest", account="demo")
        path = tmp_path / "qr.png"
        path.write_bytes(self._qr_png(build_otpauth_uri(config)))
        assert parse_totp_qr(path) == config

    def test_invalid_images_rejected(self) -> None:
        with pytest.raises(FormatError):
            decode_qr_image(b"")
        with pytest.raises(FormatError):
            decode_qr_image(b"not an image")
        with pytest.raises(FormatError):
            decode_qr_image(b"\x89PNG\r\n\x1a\n" + b"\x00" * 100)
        with pytest.raises(FormatError):
            parse_totp_qr(b"GIF89a" + b"\x00" * 64)
        with pytest.raises(FormatError):
            parse_totp_qr(b"x" * (5 * 1024 * 1024 + 1))

    def test_non_qr_image_rejected(self) -> None:
        white_png = _encode_png(64, [b"\xff\xff\xff" * 64] * 64)
        with pytest.raises(FormatError):
            decode_qr_image(white_png)

    def test_odd_width_png_round_trip(self) -> None:
        # Non-multiple-of-4 widths force QImage's stride repacking path.
        config = TotpConfig(secret=RFC_SECRET, issuer="CipherNest", account="odd")
        qr = qrcode.QRCode(error_correction=qrcode.constants.ERROR_CORRECT_M, border=1)
        qr.add_data(build_otpauth_uri(config))
        qr.make(fit=True)
        png = _qr_matrix_png(qr.get_matrix(), scale=1)
        assert parse_totp_qr(png) == config
