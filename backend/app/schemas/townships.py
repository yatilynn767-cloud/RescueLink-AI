
from pydantic import BaseModel, ConfigDict


class TownshipResponse(BaseModel):

    model_config = ConfigDict(
        from_attributes=True
    )

    township_id: str
    name: str
    dataset_version: str
    source: str


class TownshipListResponse(BaseModel):

    items: list[TownshipResponse]
    total: int
