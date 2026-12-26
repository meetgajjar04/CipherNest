"""TOTP configuration model (validated Base32 secret and RFC 6238 parameters)."""

from __future__ import annotations

import unicodedata
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from ciphernest.security.encoding import normalize_base32_secret


def _ensure_safe_text(value: str) -> str:
    if any(unicodedata.category(ch) in {"Cc", "Cf"} and ch not in {" ", "\t"} for ch in value):
        raise ValueError("Text cannot contain control or format characters.")
    return value


class TotpConfig(BaseModel):
    """Configuration for one RFC 6238 TOTP entry."""

    model_config = ConfigDict(extra="forbid")

    secret: str = Field(min_length=1, max_length=256)
    issuer: str = Field(default="", max_length=100)
    account: str = Field(default="", max_length=200)
    algorithm: Literal["SHA1", "SHA256", "SHA512"] = "SHA1"
    digits: int = Field(default=6, ge=6, le=8)
    period: int = Field(default=30, ge=15, le=120)

    @field_validator("secret")
    @classmethod
    def _validate_secret(cls, value: str) -> str:
        return normalize_base32_secret(value)

    @field_validator("issuer", "account")
    @classmethod
    def _validate_text(cls, value: str) -> str:
        return _ensure_safe_text(value).strip()
