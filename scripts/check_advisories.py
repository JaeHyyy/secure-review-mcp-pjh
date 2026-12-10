"""Poll runtime and dependency advisories from CI or a local scheduler."""

import argparse
import asyncio
import json
from pathlib import Path

from pydantic import TypeAdapter

from secure_review.advisories import Dependency, dependency_advisories, java_advisories, runtime_releases


async def collect(args, dependencies):
    runtime, java, packages = await asyncio.gather(
        runtime_releases(args.node_version, args.temurin_major),
        java_advisories(args.java_cpe) if args.java_cpe else asyncio.sleep(0, result=None),
        dependency_advisories(dependencies) if dependencies else asyncio.sleep(0, result=[]),
    )
    return {"runtime": runtime, "java": java, "dependencies": packages}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--node-version")
    parser.add_argument("--temurin-major", type=int)
    parser.add_argument("--java-cpe")
    parser.add_argument("--public-dependencies", type=Path, metavar="JSON")
    args = parser.parse_args()
    if not any((args.node_version, args.temurin_major, args.java_cpe, args.public_dependencies)):
        parser.error("specify at least one source")
    dependencies = (
        TypeAdapter(list[Dependency]).validate_json(args.public_dependencies.read_bytes())
        if args.public_dependencies else []
    )
    if args.public_dependencies and not 1 <= len(dependencies) <= 50:
        parser.error("provide 1 to 50 public dependency coordinates")
    result = asyncio.run(collect(args, dependencies))
    print(json.dumps(result, ensure_ascii=False, indent=2))
    rows = [*result["runtime"].values(), *result["dependencies"]]
    if result["java"] is not None:
        rows.append(result["java"])
    return int(any(row["status"] in {
        "source_unavailable", "invalid_cpe", "invalid_version", "unsupported_major"
    } for row in rows))


if __name__ == "__main__":
    raise SystemExit(main())
