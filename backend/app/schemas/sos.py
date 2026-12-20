"""Schemas for direct online SOS intake."""

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, FiniteFloat, model_validator


SOS_ID_PATTERN = r"^[0-9a-f]{32}$"
DEVICE_ID_PATTERN = r"^[0-9a-f]{64}$"


class SosEventSubmission(BaseModel):
    model_config = ConfigDict(extra="forbid")

    event_jws: str = Field(min_length=1, max_length=65536)


class ActorPublicKeys(BaseModel):
    model_config = ConfigDict(extra="forbid")

    s: str = Field(min_length=43, max_length=43)
    x: str = Field(min_length=43, max_length=43)


class SosLocation(BaseModel):
    model_config = ConfigDict(extra="forbid")

    latitude: FiniteFloat = Field(ge=-90, le=90)
    longitude: FiniteFloat = Field(ge=-180, le=180)
    accuracy_m: FiniteFloat = Field(ge=0, le=100000)
    captured_at_ms: int = Field(gt=0)


class SosCreatedData(BaseModel):
    model_config = ConfigDict(extra="forbid")

    input_type: Literal["one_touch"]
    language: Literal["my", "en"]
    location: SosLocation | None = None
    township_id: str | None = Field(default=None, min_length=1, max_length=100)
    township_source: Literal["gps", "manual"] | None = None
    boundary_dataset_version: str | None = Field(
        default=None,
        min_length=1,
        max_length=100,
    )

    @model_validator(mode="after")
    def validate_township_metadata(self):
        if self.township_source is not None and self.township_id is None:
            raise ValueError("township_id is required with township_source")

        if self.township_source == "gps" and self.location is None:
            raise ValueError("GPS township requires a location")

        if self.boundary_dataset_version is not None and self.township_id is None:
            raise ValueError("township_id is required with boundary version")

        return self


class SosCreatedEvent(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal[2]
    event_type: Literal["sos_created"]
    event_id: str = Field(pattern=SOS_ID_PATTERN)
    sos_id: str = Field(pattern=SOS_ID_PATTERN)
    actor_device_id: str = Field(pattern=DEVICE_ID_PATTERN)
    actor_public_keys: ActorPublicKeys
    reported_at_ms: int = Field(gt=0)
    data: SosCreatedData

    @model_validator(mode="after")
    def validate_initial_event_id(self):
        if self.event_id != self.sos_id:
            raise ValueError("Initial SOS event_id must equal sos_id")

        return self


class SosIntakeResponse(BaseModel):
    result: Literal["stored", "already_stored"]
    event_id: str
    sos_id: str
    received_at_ms: int
    delivery_status: Literal["server_stored"] = "server_stored"
    assignment_status: Literal["unassigned"] = "unassigned"
    rescue_status: Literal["unconfirmed"] = "unconfirmed"
