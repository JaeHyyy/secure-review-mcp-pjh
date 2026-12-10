"""Read-only lookups against fixed advisory and release sources."""

import asyncio
import re
from datetime import date

import httpx
from pydantic import BaseModel, Field
from typing import Literal

NODE_RELEASES = "https://nodejs.org/dist/index.json"
NODE_ADVISORIES = "https://nodejs.org/en/blog/vulnerability"
OSV_QUERY = "https://api.osv.dev/v1/query"


class Dependency(BaseModel):
    ecosystem: Literal["npm", "Maven"]
    name: str = Field(pattern=r"^[a-zA-Z0-9@_./:+-]{1,214}$")
    version: str = Field(pattern=r"^[0-9][a-zA-Z0-9_.+~-]{0,99}$")


async def runtime_releases(node_version: str | None, temurin_major: int | None):
    """Fetch release metadata on demand, with independent source errors."""
    async with httpx.AsyncClient(timeout=10) as client:
        jobs = {}
        if node_version:
            jobs["node"] = _node(client, node_version)
        if temurin_major is not None:
            jobs["temurin"] = _temurin(client, temurin_major)
        results = await asyncio.gather(*jobs.values(), return_exceptions=True)

    return {
        name: {"status": "source_unavailable"} if isinstance(result, Exception) else result
        for name, result in zip(jobs, results, strict=True)
    }


async def _node(client, version):
    normalized = version.removeprefix("v")
    if not re.fullmatch(r"[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}", normalized):
        return {"status": "invalid_version"}
    installed = tuple(map(int, normalized.split(".")))
    response = await client.get(NODE_RELEASES)
    response.raise_for_status()
    releases = [
        item for item in response.json()
        if item["security"]
        and item["version"].startswith(f"v{installed[0]}.")
        and date.fromisoformat(item["date"]) <= date.today()
    ]
    if not releases:
        return {"status": "no_security_release_found", "source": NODE_ADVISORIES}

    latest = max(releases, key=lambda item: _node_tuple(item["version"]))
    return {
        "installed": normalized,
        "status": "security_update_available"
        if installed < _node_tuple(latest["version"]) else "at_or_above_latest_security_release",
        "latest_security_release": latest["version"],
        "release_date": latest["date"],
        "source": NODE_ADVISORIES,
        "note": "Release comparison only. Check lifecycle and advisory applicability separately.",
    }


def _node_tuple(version):
    return tuple(map(int, version.removeprefix("v").split(".")))


async def _temurin(client, major):
    if major not in {8, 11, 17, 21, 25}:
        return {"status": "unsupported_major"}
    response = await client.get(
        f"https://api.github.com/repos/adoptium/temurin{major}-binaries/releases/latest"
    )
    response.raise_for_status()
    release = response.json()
    return {
        "status": "release_found",
        "latest_release": release["tag_name"],
        "published_at": release["published_at"],
        "source": release["html_url"],
        "note": "Temurin release metadata. Compare with the deployed vendor and its CVE advisory.",
    }


async def dependency_advisories(dependencies: list[Dependency]):
    """Look up exact installed versions, preserving individual failure states."""
    semaphore = asyncio.Semaphore(5)
    async with httpx.AsyncClient(timeout=10) as client:

        async def lookup(dep):
            async with semaphore:
                try:
                    response = await client.post(OSV_QUERY, json={
                        "version": dep.version,
                        "package": {"ecosystem": dep.ecosystem, "name": dep.name},
                    })
                    response.raise_for_status()
                    payload = response.json()
                    matches = [
                        {"id": item["id"], "summary": item.get("summary"),
                         "source": f"https://osv.dev/vulnerability/{item['id']}"}
                        for item in payload.get("vulns", []) if not item.get("withdrawn")
                    ]
                    return {**dep.model_dump(), "status": "matches" if matches else "no_matches",
                            "advisories": matches}
                except (httpx.HTTPError, ValueError, TypeError, KeyError, AttributeError):
                    return {**dep.model_dump(), "status": "source_unavailable"}

        return await asyncio.gather(*(lookup(dep) for dep in dependencies))


async def java_advisories(cpe: str):
    """Look up an exact deployed Java CPE in NVD, without assuming vendor equivalence."""
    if not re.fullmatch(r"cpe:2\.3:a:[\w.-]+:[\w.-]+:[\w.+-]+(?::[\w.*+-]+){7}", cpe):
        return {"status": "invalid_cpe"}
    source = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    try:
        async with httpx.AsyncClient(timeout=15) as client:
            response = await client.get(source, params={"cpeName": cpe, "isVulnerable": ""})
            response.raise_for_status()
            data = response.json()
            cves = [
                {"id": row["cve"]["id"], "source": "https://nvd.nist.gov/vuln/detail/" + row["cve"]["id"]}
                for row in data["vulnerabilities"]
            ]
        return {
            "status": "matches" if cves else "no_matches",
            "advisories": cves,
            "partial": data["totalResults"] > len(cves),
            "note": "Verify vendor advisory and configuration before concluding applicability.",
        }
    except (httpx.HTTPError, ValueError, KeyError, TypeError):
        return {"status": "source_unavailable"}
