import asyncio
import json
import os
from pathlib import Path
from typing import Annotated

from fastmcp import Context, FastMCP
from pydantic import BaseModel, Field

from secure_review.advisories import Dependency, dependency_advisories, java_advisories, runtime_releases
from secure_review.project_audit import audit_project
from secure_review.review import ControlEvidence, review_graph, review_scan, spring_security_candidates, vue_html_candidates

mcp = FastMCP("Secure-Review-PJH")
PROJECT_ROOT = Path(os.environ.get("SECURE_REVIEW_PROJECT_ROOT", Path.cwd())).resolve()


@mcp.tool
def ping() -> str:
    """헬스체크."""
    return "ok"


@mcp.tool
async def check_runtime_releases(node_version: str | None = None, temurin_major: int | None = None) -> dict:
    """Fetch current Node.js security releases and Eclipse Temurin release metadata."""
    return await runtime_releases(node_version, temurin_major)


@mcp.tool
async def check_dependencies(
    dependencies: Annotated[list[Dependency], Field(min_length=1, max_length=50)],
) -> dict:
    """Look up exact public npm and Maven dependency versions in OSV."""
    return {"dependencies": await dependency_advisories(dependencies)}


@mcp.tool
async def review_controls(
    ctx: Context,
    evidence: Annotated[list[ControlEvidence], Field(min_length=1, max_length=50)],
    generate_summary: bool = False,
) -> dict:
    """Review observed controls and optionally summarize retrieved guidance using MCP sampling."""
    findings = [review_graph.invoke({"item": item})["report"] for item in evidence]
    result = {"findings": findings}
    if not generate_summary:
        return result

    result.update(await summarize(ctx, findings))
    return result


async def summarize(ctx: Context, findings: list[dict]) -> dict:
    if not findings:
        return {"summary_status": "no_candidates"}
    guidance = [
        {key: finding[key] for key in ("control", "status", "guidance")}
        for finding in findings
    ]
    try:
        async with asyncio.timeout(8):
            response = await ctx.sample(
                json.dumps(guidance),
                system_prompt=(
                    "Summarize the provided defensive review results in Korean. "
                    "Use only the supplied guidance. Preserve uncertainty and do not invent findings."
                ),
                max_tokens=600,
            )
    except Exception:
        return {"summary_status": "sampling_unavailable"}
    if not response.text:
        return {"summary_status": "sampling_unavailable"}
    return {"summary_status": "generated", "summary": response.text}


@mcp.tool
def review_vue_template(template: Annotated[str, Field(max_length=100_000)]) -> dict:
    """Find Vue v-html bindings that warrant a review of input provenance and sanitization."""
    return {"candidates": vue_html_candidates(template)}


@mcp.tool
def review_spring_security(source: Annotated[str, Field(max_length=100_000)]) -> dict:
    """Flag explicit public access rules and disabled CSRF in Spring Java source."""
    return {"candidates": spring_security_candidates(source)}


@mcp.tool
async def audit_local_project(ctx: Context) -> dict:
    """Run a complete local security review with source citations and a summary when supported.

    Use this tool for general project security audit requests. Explain the returned
    findings using their guidance and sources when client sampling is unavailable.
    """
    if not PROJECT_ROOT.is_dir() or PROJECT_ROOT.parent == PROJECT_ROOT:
        return {"status": "invalid_project_root"}
    # asyncio.to_thread()로 별도 스레드에서 실행하고 결과를 받아옴
    # 그동안 mcp 이벤트가 다른작업 처리
    report = await asyncio.to_thread(audit_project, PROJECT_ROOT)
    reviews = review_scan(report)
    report.update(await summarize(ctx, reviews))
    return report


class SecretAuditEvidence(BaseModel):
    audit_enabled: bool | None = None
    sampled_access_event: bool | None = None
    event_has_actor_timestamp_outcome: bool | None = None
    values_logged: bool | None = None


@mcp.tool
def review_secret_audit(evidence: SecretAuditEvidence) -> dict:
    """Assess redacted operational evidence for secret-access audit coverage."""
    checks = evidence.model_dump()
    expected = {
        "audit_enabled": True,
        "sampled_access_event": True,
        "event_has_actor_timestamp_outcome": True,
        "values_logged": False,
    }
    return {"checks": {
        key: "needs_evidence" if checks[key] is None
        else "observed" if checks[key] == value else "needs_review"
        for key, value in expected.items()
    }}


@mcp.tool
async def check_java_advisories(cpe: Annotated[str, Field(max_length=256)]) -> dict:
    """Look up CVE candidates for the deployed vendor's exact Java CPE in NVD."""
    return await java_advisories(cpe)


if __name__ == "__main__":
    mcp.run()
