"""Hybrid TLS lab API (docs/API.md "Hybrid TLS lab"; decision D5). Every handshake is real."""

from __future__ import annotations

from typing import Literal

from fastapi import APIRouter, Request
from pydantic import BaseModel, ConfigDict

from ..scanner import lab

router = APIRouter(prefix="/tls/lab", tags=["tls-lab"])

EndpointId = Literal["classical", "hybrid", "pq-auth"]
ProfileId = Literal["classical", "hybrid", "hybrid-p256", "hybrid-p384"]


class HandshakeBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    endpoint_id: EndpointId
    client_profile: ProfileId


class CompareBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    endpoint_id: EndpointId = "hybrid"


@router.get("/endpoints")
def list_endpoints() -> list[dict]:
    return lab.endpoints()


@router.get("/client-profiles")
def list_profiles() -> list[dict]:
    return lab.client_profiles()


@router.post("/handshake")
def handshake(body: HandshakeBody) -> dict:
    return lab.handshake(body.endpoint_id, body.client_profile)


@router.post("/compare")
def compare(body: CompareBody | None = None) -> dict:
    endpoint = (body or CompareBody()).endpoint_id
    return {"classical": lab.handshake(endpoint, "classical"), "hybrid": lab.handshake(endpoint, "hybrid")}


@router.get("/verification")
def verification(request: Request) -> dict:
    proto = request.headers.get("x-forwarded-proto") or request.url.scheme
    return lab.verification_info(lab.handshake("hybrid", "hybrid"), proto)
