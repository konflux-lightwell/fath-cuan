from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from fath_cuan.models.validators import validate_advisory_id, validate_vuln_ids


class Evidence(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    additional_tags: list[str] = Field(alias="additionalTags")
    digest_ref: str = Field(alias="digestRef")
    ref: str


class InputDocument(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    build_id: str = Field(alias="buildId")
    created: datetime
    vulns: list[str]
    primary_gav: str = Field(alias="primaryGav")
    upstream_version: str | None = Field(default=None, alias="upstreamVersion")
    # Optional: consumed by neither the OSV converter nor `index migrate`, so a
    # trimmed legacy index (lacking these) still migrates rather than failing
    # validation on fields the code is about to discard.
    evidence: Evidence | None = None
    gav_count: int = Field(default=0, alias="gavCount")
    gav_index_tag: str = Field(default="", alias="gavIndexTag")
    gavs: list[str] = Field(default_factory=list)
    advisory_id: str | None = Field(default=None, alias="advisoryId")

    @model_validator(mode="before")
    @classmethod
    def _one_upstream_version(cls, data: Any) -> Any:
        """Reject ``upstreamVersion`` and ``upstream_version`` with different values.

        With both, pydantic would silently keep one of them.
        """
        if (
            isinstance(data, Mapping)
            and data.get("upstreamVersion") is not None
            and data.get("upstream_version") is not None
            and data["upstreamVersion"] != data["upstream_version"]
        ):
            raise ValueError(
                "upstreamVersion and upstream_version are both set, with different values "
                f"({data['upstreamVersion']!r}, {data['upstream_version']!r})"
            )
        return data

    @field_validator("vulns")
    @classmethod
    def _valid_vuln_ids(cls, value: list[str]) -> list[str]:
        return validate_vuln_ids(value)

    @field_validator("advisory_id")
    @classmethod
    def _valid_advisory_id(cls, value: str | None) -> str | None:
        return validate_advisory_id(value)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> InputDocument:
        return cls.model_validate(data)
