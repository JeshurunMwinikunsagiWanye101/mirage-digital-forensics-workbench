"""Pydantic request/response validation models for the JSON API."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator


class LoginRequest(BaseModel):
    username: str = Field(min_length=3, max_length=40)
    password: str = Field(min_length=1, max_length=256)


class UserCreateRequest(BaseModel):
    username: str = Field(min_length=3, max_length=40, pattern=r"^[A-Za-z0-9_.-]+$")
    password: str = Field(min_length=10, max_length=256)
    role: Literal["admin", "investigator", "viewer"]
    display_name: str = Field(default="", max_length=80)


class CaseCreateRequest(BaseModel):
    case_id: str = Field(min_length=6, max_length=48, pattern=r"^CASE-[A-Za-z0-9_-]{1,40}$")
    title: str = Field(min_length=3, max_length=160)
    description: str = Field(default="", max_length=4000)
    lead_investigator: str = Field(min_length=2, max_length=80)


class CaseStatusRequest(BaseModel):
    status: Literal["OPEN", "ACTIVE", "CLOSED"]
    reason: str = Field(default="", max_length=1000)


class CaseUpdateRequest(BaseModel):
    title: str | None = Field(default=None, min_length=3, max_length=160)
    description: str | None = Field(default=None, max_length=4000)
    lead_investigator: str | None = Field(default=None, min_length=2, max_length=80)


class EvidenceImportRequest(BaseModel):
    case_id: str = Field(min_length=6, max_length=48, pattern=r"^CASE-[A-Za-z0-9_-]{1,40}$")
    evidence_id: str = Field(min_length=4, max_length=46, pattern=r"^EV-[A-Za-z0-9_-]{1,40}$")
    filename: str = Field(min_length=1, max_length=120)
    category: Literal["log", "csv", "text", "config", "binary", "other"]
    content_b64: str = Field(min_length=4, max_length=2_000_000)
    acquisition_time: str = Field(default="", max_length=40)
    source_description: str = Field(default="", max_length=1000)
    acquisition_notes: str = Field(default="", max_length=2000)

    @field_validator("filename")
    @classmethod
    def check_filename(cls, v: str) -> str:
        from .security import sanitize_filename
        return sanitize_filename(v)


class WorkingCopyRequest(BaseModel):
    new_evidence_id: str | None = Field(default=None, pattern=r"^EV-[A-Za-z0-9_-]{1,40}$")
    examination_notes: str = Field(default="", max_length=2000)


class IntegrityVerifyRequest(BaseModel):
    notes: str = Field(default="", max_length=1000)


class CustodyCreateRequest(BaseModel):
    case_id: str = Field(min_length=6, max_length=48, pattern=r"^CASE-[A-Za-z0-9_-]{1,40}$")
    evidence_id: str | None = Field(default=None, pattern=r"^EV-[A-Za-z0-9_-]{1,40}$")
    from_custodian: str = Field(min_length=2, max_length=80)
    to_custodian: str = Field(min_length=2, max_length=80)
    reason: str = Field(min_length=3, max_length=1000)
    event_time: str = Field(default="", max_length=40)


class NoteCreateRequest(BaseModel):
    body: str = Field(min_length=3, max_length=5000)


class StandardResponse(BaseModel):
    model_config = ConfigDict(extra="ignore")
    status: str
    message: str = ""
