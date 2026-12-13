from pathlib import Path
import json
from typing import Literal, Annotated
from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictFloat, StrictStr, field_validator, model_validator
from jsonschema import Draft202012Validator, FormatChecker

ROOT = Path(__file__).resolve().parents[1]
CONTRACTS = ROOT / 'docs' / 'contracts'
FEATURES = tuple(json.loads(Path(__file__).with_name('features.json').read_text(encoding='utf-8')))
NonBlank = Annotated[StrictStr, Field(pattern=r'\S')]
Score = Annotated[StrictFloat, Field(ge=0, le=1, allow_inf_nan=False)]
# scikit-learn converts RF inputs to float32 internally.
FLOAT32_MAX = 3.4028234663852886e38
Finite = Annotated[StrictFloat, Field(allow_inf_nan=False, ge=-FLOAT32_MAX, le=FLOAT32_MAX)]
Severity = Literal['low', 'medium', 'high', 'critical']
Service = Literal['SVC-PORTAL-DEMO', 'SVC-TRANSFER-DEMO', 'SVC-REPORTING-DEMO']
Source = Literal['simulation_context', 'soc_qualification', 'unknown']


def validator(name):
    return Draft202012Validator(json.loads((CONTRACTS / f'{name}.schema.json').read_text(encoding='utf-8-sig')), format_checker=FormatChecker())


def valid_timestamp(value):
    if not value.endswith('Z') or not FormatChecker().conforms(value, 'date-time'):
        raise ValueError('Expected an RFC 3339 UTC timestamp ending in Z')
    return value


class Context(BaseModel):
    model_config = ConfigDict(extra='forbid', strict=True)
    schema_version: Literal['1.0']
    event_id: NonBlank
    service_id: Service
    severity: Severity
    attack_type: NonBlank
    attack_type_source: Source
    timestamp: StrictStr
    simulation: StrictBool

    @field_validator('simulation')
    @classmethod
    def simulated_only(cls, value):
        if value is not True:
            raise ValueError('Simulation only')
        return value

    @field_validator('timestamp')
    @classmethod
    def utc_timestamp(cls, value):
        return valid_timestamp(value)

    @model_validator(mode='after')
    def consistent_type(self):
        if (self.attack_type_source == 'unknown') != (self.attack_type == 'UNKNOWN'):
            raise ValueError('UNKNOWN and source unknown must occur together')
        return self


class DetectionRequest(Context):
    features: dict[str, Finite] = Field(json_schema_extra={
        "properties": {name: {"type": "number", "minimum": -FLOAT32_MAX, "maximum": FLOAT32_MAX} for name in FEATURES},
        "required": list(FEATURES), "additionalProperties": False,
    })

    @field_validator('features', mode='before')
    @classmethod
    def feature_types(cls, value):
        if not isinstance(value, dict):
            raise ValueError('Expected a named feature object')
        if set(value) != set(FEATURES):
            raise ValueError('Expected exactly the 78 E0 feature names')
        if any(type(v) not in (int, float) for v in value.values()):
            raise ValueError('Feature values must be JSON numbers')
        return value


class Alert(Context):
    alert_id: NonBlank
    detector: Literal['random_forest', 'lstm', 'baseline', 'gradient_boosting']
    model_version: NonBlank
    predicted_label: Literal['ATTACK']
    attack_score: Score
    explanation_ref: NonBlank | None = None

    @model_validator(mode='after')
    def qualified_v81(self):
        if self.detector == 'gradient_boosting':
            if (self.model_version != '8.1' or self.attack_type != 'WEB Reconnaissance'
                    or self.attack_type_source != 'soc_qualification'):
                raise ValueError('V8.1 requires explicit SOC qualification')
        return self

    @model_validator(mode='before')
    @classmethod
    def no_null_ref(cls, value):
        if isinstance(value, dict) and 'explanation_ref' in value and value['explanation_ref'] is None:
            raise ValueError('Omit explanation_ref if unavailable')
        return value


class DetectionResult(BaseModel):
    model_config = ConfigDict(extra='forbid', strict=True)
    schema_version: Literal['1.0']
    event_id: NonBlank
    detection_id: NonBlank
    detector: Literal['random_forest']
    model_version: NonBlank
    predicted_label: Literal['BENIGN', 'ATTACK']
    attack_score: Score
    service_id: Service
    timestamp: StrictStr
    simulation: Literal[True]
    alert: Alert | None


class Health(BaseModel):
    status: Literal['ok'] = 'ok'
