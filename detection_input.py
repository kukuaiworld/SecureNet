"""Input validation for optional IDS samples. Raw data must never enter the event table."""
from typing import Annotated
from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field, TypeAdapter, ValidationError
from starlette.concurrency import run_in_threadpool
from request_model import classify, normalize, parts, flow_score, CIC_EXTRA


class Sample(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, allow_inf_nan=False)


class RequestSample(Sample):
    target: str = Field(min_length=1, max_length=8192)
    form: str = Field(default="", max_length=8192)


class RawSample(Sample):
    request: str = Field(min_length=1, max_length=20000)


class ParameterSample(Sample):
    parameter: str = Field(min_length=1, max_length=8192)


Row = Annotated[list[float], Field(min_length=15,max_length=15)]


class NetworkSample(Sample):
    rows: list[Row] = Field(min_length=96,max_length=96)
    extra: list[float] = Field(min_length=len(CIC_EXTRA),max_length=len(CIC_EXTRA))


samples = TypeAdapter(RequestSample | RawSample | ParameterSample | NetworkSample)


def inspect_sample(payload):
    try:
        sample = samples.validate_python(payload)
        if isinstance(sample, NetworkSample):
            return flow_score(sample.rows, sample.extra)
        if isinstance(sample, ParameterSample):
            return classify((normalize(sample.parameter),))
        if isinstance(sample, RawSample):
            # A single already-framed request from an authenticated log producer.
            # Do not parse transport framing or feed credentials into the classifier.
            headers, _, body = sample.request.replace("\r\n", "\n").partition("\n\n")
            method, target, version = headers.split("\n", 1)[0].split(" ")
            if not method.isalpha() or not version.startswith("HTTP/") or len(method)>16:
                raise ValueError
            sample = RequestSample(target=target, form=body)
        if sample.target.count("&") + sample.form.count("&") > 128:
            raise ValueError
        fields = parts(sample.target, sample.form)
        if len(fields)>160:
            raise ValueError
        return classify(fields)
    except (ValueError, RecursionError, OverflowError, ValidationError):
        raise HTTPException(422,"Invalid detection sample") from None


async def inspect_async(payload):
    return await run_in_threadpool(inspect_sample, payload)
