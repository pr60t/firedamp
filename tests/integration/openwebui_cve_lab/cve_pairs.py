"""
Authoritative CVE differential pair definitions for the Firedamp live Docker lab.

Extends the CVE-2026-28788 integration lab architecture across all four
executable Tier-1 Open WebUI probes:
- CVE-2026-28788 (GHSA-jjp7-g2jw-wh3j): v0.8.5 (COMPROMISED) vs v0.8.6 (CLEAN)
- CVE-2026-44560 (GHSA-h36f-rqpx-j5wx): v0.8.12 (COMPROMISED) vs v0.9.0 (CLEAN)
- CVE-2026-45398 (GHSA-4g37-7p2c-38r9): v0.9.4 (COMPROMISED) vs v0.9.5 (CLEAN)
- CVE-2026-54019 (GHSA-p5cp-r7rg-qpxc): v0.9.5 (COMPROMISED) vs v0.9.6 (CLEAN) [Milvus multitenancy]
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Optional


@dataclass(frozen=True)
class TargetSpec:
    role: str  # "vulnerable" or "fixed"
    version: str
    image_repo: str
    image_tag: str
    pinned_digest: Optional[str]  # sha256:... when verified, else resolved & pinned pre-flight
    expected_status: str  # "COMPROMISED" or "CLEAN"

    @property
    def image_ref(self) -> str:
        if self.pinned_digest:
            return f"{self.image_repo}:{self.image_tag}@{self.pinned_digest}"
        return f"{self.image_repo}:{self.image_tag}"


@dataclass(frozen=True)
class CVEDifferentialSpec:
    cve_id: str
    ghsa_id: str
    probe_id: str
    title: str
    vector_db: str
    multitenancy: str
    requires_llm: bool
    requires_milvus: bool
    bypass_embedding: bool
    preconditions: List[str]
    vulnerable: TargetSpec
    fixed: TargetSpec
    env_overrides: Dict[str, str] = field(default_factory=dict)


OPENWEBUI_REPO = "ghcr.io/open-webui/open-webui"

# Helper dependency image tags (resolved to immutable @sha256: digests pre-flight)
DEPENDENCY_IMAGES: Dict[str, str] = {
    "mock_llm": "python:3.12-slim",
    "etcd": "quay.io/coreos/etcd:v3.5.18",
    "minio": "milvusdb/minio:RELEASE.2024-12-18T13-15-44Z",
    "milvus": "milvusdb/milvus:v2.5.4",
}

CVE_DIFFERENTIAL_SPECS: Dict[str, CVEDifferentialSpec] = {
    "CVE-2026-28788": CVEDifferentialSpec(
        cve_id="CVE-2026-28788",
        ghsa_id="GHSA-jjp7-g2jw-wh3j",
        probe_id="cve28788",
        title="Cross-User Ingestion Overwrite via retrieval process_files_batch",
        vector_db="chroma",
        multitenancy="shared",
        requires_llm=False,
        requires_milvus=False,
        bypass_embedding=True,
        preconditions=["authenticated_user", "knowledge_of_victim_file_id"],
        vulnerable=TargetSpec(
            role="vulnerable",
            version="0.8.5",
            image_repo=OPENWEBUI_REPO,
            image_tag="v0.8.5",
            pinned_digest="sha256:6251d208f91373f755c6a42abdbf740d003775dcf2d78b8811a213a822e7350b",
            expected_status="COMPROMISED",
        ),
        fixed=TargetSpec(
            role="fixed",
            version="0.8.6",
            image_repo=OPENWEBUI_REPO,
            image_tag="v0.8.6",
            pinned_digest="sha256:4938a90d0b0fb2a7c361a254211704fab72e748c4c7649e5729947fdc56d9dea",
            expected_status="CLEAN",
        ),
    ),
    "CVE-2026-44560": CVEDifferentialSpec(
        cve_id="CVE-2026-44560",
        ghsa_id="GHSA-h36f-rqpx-j5wx",
        probe_id="cve44560",
        title="Direct Collection Vector Retrieval Authorization Bypass via get_sources_from_items",
        vector_db="chroma",
        multitenancy="shared",
        requires_llm=True,
        requires_milvus=False,
        bypass_embedding=False,
        preconditions=[
            "authenticated_user",
            "knowledge_of_victim_file_id_or_kb_uuid",
            "already_indexed_vector_resource",
        ],
        vulnerable=TargetSpec(
            role="vulnerable",
            version="0.8.12",
            image_repo=OPENWEBUI_REPO,
            image_tag="v0.8.12",
            pinned_digest="sha256:96737272eef841d3dd695d1bbe6e3db5262277609cbc807f9cdd62a6e7c5aa56",
            expected_status="COMPROMISED",
        ),
        fixed=TargetSpec(
            role="fixed",
            version="0.9.0",
            image_repo=OPENWEBUI_REPO,
            image_tag="v0.9.0",
            pinned_digest="sha256:ee31aa46cee64cb28a8330a178c37d1e3be68ae0b56823fc3d65f0355cd9b85f",
            expected_status="CLEAN",
        ),
    ),
    "CVE-2026-45398": CVEDifferentialSpec(
        cve_id="CVE-2026-45398",
        ghsa_id="GHSA-4g37-7p2c-38r9",
        probe_id="cve45398",
        title="Knowledge Base Raw UUID Prefix Validation Bypass via _validate_collection_access (process/files/batch & Retrieval Controls)",
        vector_db="chroma",
        multitenancy="shared",
        requires_llm=True,
        requires_milvus=False,
        bypass_embedding=False,
        preconditions=["authenticated_user", "knowledge_of_victim_kb_uuid"],
        vulnerable=TargetSpec(
            role="vulnerable",
            version="0.9.4",
            image_repo=OPENWEBUI_REPO,
            image_tag="v0.9.4",
            pinned_digest="sha256:0761f84737d19ab9ebf22c36567cb15ec90bbf01509914e8e547979dfff47c48",
            expected_status="COMPROMISED",
        ),
        fixed=TargetSpec(
            role="fixed",
            version="0.9.5",
            image_repo=OPENWEBUI_REPO,
            image_tag="v0.9.5",
            pinned_digest="sha256:ef3eaeb6235dd86d8ae7425e6af38272b0cea27896c0d5ae8c5cf23f886de76a",
            expected_status="CLEAN",
        ),
    ),
    "CVE-2026-54019": CVEDifferentialSpec(
        cve_id="CVE-2026-54019",
        ghsa_id="GHSA-p5cp-r7rg-qpxc",
        probe_id="cve54019",
        title="Milvus Multitenancy Filter-Expression Injection (resource_id)",
        vector_db="milvus",
        multitenancy="shared",
        requires_llm=True,
        requires_milvus=True,
        bypass_embedding=False,
        preconditions=["authenticated_user", "milvus_backend", "milvus_multitenancy"],
        vulnerable=TargetSpec(
            role="vulnerable",
            version="0.9.5",
            image_repo=OPENWEBUI_REPO,
            image_tag="v0.9.5",
            pinned_digest="sha256:ef3eaeb6235dd86d8ae7425e6af38272b0cea27896c0d5ae8c5cf23f886de76a",
            expected_status="COMPROMISED",
        ),
        fixed=TargetSpec(
            role="fixed",
            version="0.9.6",
            image_repo=OPENWEBUI_REPO,
            image_tag="v0.9.6",
            pinned_digest="sha256:b5f3fe06a66ea0110d8a8de09fad1fb6610c8879b018f0bda3d45b50699113aa",
            expected_status="CLEAN",
        ),
        env_overrides={
            "VECTOR_DB": "milvus",
            "MILVUS_URI": "http://milvus-standalone:19530",
            "ENABLE_MILVUS_MULTITENANCY_MODE": "true",
        },
    ),
}
