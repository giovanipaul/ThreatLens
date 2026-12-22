from pydantic import BaseModel, Field


class RowError(BaseModel):
    row: int = Field(ge=1)
    error: str


class ImportSummary(BaseModel):
    filename: str
    lines_received: int = Field(ge=0)
    events_parsed: int = Field(ge=0)
    events_saved: int = Field(ge=0)
    alerts_generated: int = Field(ge=0)
    alerts_saved: int = Field(ge=0)

    rows_rejected: int = Field(default=0, ge=0)
    row_errors: list[RowError] = Field(default_factory=list)
