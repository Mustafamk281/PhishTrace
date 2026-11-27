"""Request schemas — field-level validation on the server (types, lengths, enumerations)."""
from __future__ import annotations

from typing import Literal, Optional

from pydantic import BaseModel, ConfigDict, Field

Username = Field(min_length=3, max_length=32, pattern=r"^[A-Za-z0-9_.-]+$")


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class LoginIn(Strict):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=128)


class ChangePasswordIn(Strict):
    old_password: str = Field(min_length=1, max_length=128)
    new_password: str = Field(min_length=1, max_length=128)


class NoteIn(Strict):
    body: str = Field(min_length=1, max_length=5000)


class TriageIn(Strict):
    triage_status: Literal["open", "confirmed_phishing", "false_positive", "closed"]


class RulesUpdateIn(Strict):
    changes: dict
    reason: str = Field(min_length=5, max_length=300)
    confirm: bool = False


class UserCreateIn(Strict):
    username: str = Username
    password: str = Field(min_length=1, max_length=128)
    role: Literal["admin", "analyst", "viewer"]


class UserUpdateIn(Strict):
    role: Optional[Literal["admin", "analyst", "viewer"]] = None
    active: Optional[bool] = None
    unlock: Optional[bool] = None
    confirm: bool = False


class PurgeIn(Strict):
    confirm_case_id: str = Field(min_length=32, max_length=32)
    reason: str = Field(min_length=5, max_length=300)
