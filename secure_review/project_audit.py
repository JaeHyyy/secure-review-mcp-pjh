"""Bounded, read-only checks for a locally checked-out project."""

import os
import re
import subprocess
from pathlib import Path

MAX_FILES = 2500
MAX_BYTES = 256_000
SKIP_DIRS = {".git", ".venv", ".venvs", "node_modules", "target", "dist", "build",
             "__pycache__", ".idea", ".gradle", ".aws", ".codex", ".agents"}
CONFIG_EXTENSIONS = {".yml", ".yaml", ".properties", ".json", ".toml", ".xml", ".conf",
                     ".ini", ".env", ".pem", ".key"}
SOURCE_EXTENSIONS = {".java", ".kt", ".js", ".ts", ".vue", ".mjs", ".cjs"}
SECRET_ASSIGNMENT = re.compile(
    r"""^\s*(?:export\s+)?["']?(?P<key>[\w.-]*(?:password|passwd|secret|api[-_]?key|"""
    r"""private[-_]?key|access[-_]?token|client[-_]?secret)[\w.-]*)["']?\s*[:=]\s*(?P<value>.+)""",
    re.IGNORECASE,
)
PLACEHOLDER = re.compile(
    r"""^(?:\$\{[\w.-]+\}|\$[\w]+|\{\{.+\}\}|<[^>]+>|(?:change[-_]?me|example|placeholder|"""
    r"""your[-_][\w-]+|null|none|true|false|\*+))$""",
    re.IGNORECASE,
)
PEM = re.compile(r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----")

# These signals identify review locations. Applicability depends on runtime policy and data flow.
SOURCE_RULES = {
    "api_route": r"@(?:Request|Get|Post|Put|Patch|Delete)Mapping\b",
    "public_api": r"\.permitAll\s*\(\s*\)|@PermitAll\b",
    "resource_authorization": r"\b(?:findById|deleteById|getReferenceById)\s*\(",
    "jwt_validation": r"\b(?:JWT\.decode|jwtDecode|decodeJwt|NimbusJwtDecoder)\s*\(",
    "csrf": r"\.csrf\s*\(.*(?:\.disable\s*\(|::disable)",
    "cors": r"""(?:allowedOrigins|allowedOriginPatterns|addAllowedOrigin)\s*\(\s*["']\*["']""",
    "vue_html": r"\bv-html\s*=|\binnerHTML\s*=",
    "sql_injection": r"\b(?:SELECT|INSERT|UPDATE|DELETE)\b[^;]*(?:\+|\$\{)",
    "ssrf": r"\b(?:RestTemplate|WebClient|new URL\s*\(|fetch\s*\(|axios\.(?:get|post)\s*\()",
    "file_handling": r"\b(?:MultipartFile|getOriginalFilename|sendFile|Files\.(?:copy|write|readAllBytes))\b",
    "env_access": r"\b(?:System\.getenv\s*\(|process\.env\b|import\.meta\.env\b)",
    "possible_sensitive_logging": (
        r"\b(?:console\.\w+|(?:log|logger)\.\w+)\s*\(.*"
        r"(?:getenv|process\.env|import\.meta\.env|password|secret|token|authorization)\b"
    ),
    "insecure_tls": r"rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED.*[=:].*[\x220\x27]",
    "command_execution": r"\b(?:Runtime\.getRuntime\(\)\.exec|ProcessBuilder|child_process)\b",
    "unsafe_deserialization": r"\b(?:ObjectInputStream|enableDefaultTyping|activateDefaultTyping)\b",
}
CONFIG_RULES = {
    "management_exposure": r"""(?:management\.endpoints\.web\.exposure\.include|\binclude)\s*[:=]\s*["']?\*""",
    "management_exposure_empty_profile": r"^\s*management\.endpoint\.(?:env|configprops)\.show-values\s*[:=]\s*always\b",
    "public_dev_server": r"""\bhost\s*:\s*(?:true\b|["']0\.0\.0\.0["'])""",
    "debug_enabled": r"^\s*(?:debug|trace)\s*[:=]\s*true\b",
    "insecure_cookie": r"^\s*(?:server\.servlet\.session\.cookie\.)?(?:http-only|secure)\s*[:=]\s*false\b",
}
SOURCE_RULES = {key: re.compile(pattern, re.IGNORECASE) for key, pattern in SOURCE_RULES.items()}
CONFIG_RULES = {key: re.compile(pattern, re.IGNORECASE) for key, pattern in CONFIG_RULES.items()}


def _git(root, *args):
    return subprocess.run(
        ["git", "-C", str(root), *args], stdin=subprocess.DEVNULL, capture_output=True, timeout=8, check=False,
        env={key: value for key, value in os.environ.items() if not key.startswith("GIT_")},
    )


def _env_name(name):
    return name == ".env" or name.startswith(".env.") or name.endswith(".env")


def _env_example(name):
    return name.endswith((".example", ".sample", ".template"))


def _env_git(root, paths, directories):
    if not (root / ".git").exists():
        return {"status": "git_root_unavailable", "files": []}
    try:
        top = _git(root, "rev-parse", "--show-toplevel")
        if top.returncode or Path(os.fsdecode(top.stdout.rstrip(b"\n"))).resolve() != root:
            return {"status": "git_root_unavailable", "files": []}
        index = _git(root, "ls-files", "-z", "--cached", "--", ".env", ".env.*",
                     ":(glob)**/.env", ":(glob)**/.env.*", ":(glob)**/*.env")
        if index.returncode:
            return {"status": "git_index_unavailable", "files": []}
        tracked = {os.fsdecode(path) for path in index.stdout.split(b"\0") if path}
        probes = {str(directory / name) for directory in directories
                  for name in (".env", ".env.local", ".env.production", ".env.production.local",
                               ".env.development", ".env.test")}
        items = sorted(paths | tracked | probes)
        ignored = subprocess.run(
            ["git", "-C", str(root), "check-ignore", "--no-index", "-v", "-z", "--stdin"],
            input=b"".join(os.fsencode(path) + b"\0" for path in items),
            capture_output=True, timeout=8, check=False,
            env={key: value for key, value in os.environ.items() if not key.startswith("GIT_")},
        )
        if ignored.returncode not in (0, 1):
            return {"status": "git_ignore_unavailable", "files": []}
        fields = ignored.stdout.split(b"\0")[:-1]
        rules = {}
        for rule_source, _, pattern, path in zip(
            fields[::4], fields[1::4], fields[2::4], fields[3::4], strict=True
        ):
            if not pattern.startswith(b"!"):
                rules[os.fsdecode(path)] = Path(os.fsdecode(rule_source))
        def project_ignore(path):
            rule = rules.get(path)
            return rule is not None and not rule.is_absolute() and rule.name == ".gitignore"

        return {"status": "checked", "files": [
            {"path": path, "exists_in_scan": path in paths, "tracked": path in tracked,
             "ignored": path in rules, "project_gitignore": project_ignore(path),
             "status": "needs_review" if path in tracked or not project_ignore(path) else "covered"}
            for path in items if not _env_example(Path(path).name)
        ]}
    except (OSError, subprocess.TimeoutExpired):
        return {"status": "git_unavailable", "files": []}


def _file_findings(path, relative):
    suffix = path.suffix.lower()
    env = _env_name(path.name)
    config = env or suffix in CONFIG_EXTENSIONS or path.name in {"Dockerfile", "Jenkinsfile"}
    source = suffix in SOURCE_EXTENSIONS
    if not (config or source):
        return [], False
    with path.open("rb") as handle:
        content = handle.read(MAX_BYTES + 1)
    if len(content) > MAX_BYTES or b"\0" in content:
        return [], True

    findings = []
    for number, line in enumerate(content.decode("utf-8", errors="replace").splitlines(), 1):
        if line.lstrip().startswith(("#", "//", "*", "<!--")):
            continue
        rules = []
        if config:
            rules.extend(key for key, pattern in CONFIG_RULES.items() if pattern.search(line))
            match = SECRET_ASSIGNMENT.match(line)
            if match:
                value = re.split(r"\s+#", match["value"], maxsplit=1)[0].strip().rstrip(",").strip("'\x22")
                if value and not PLACEHOLDER.fullmatch(value):
                    rules.append("literal_secret_candidate")
        if config or source:
            if PEM.search(line):
                rules.append("private_key_material")
        if source:
            rules.extend(key for key, pattern in SOURCE_RULES.items() if pattern.search(line))
            rules.extend(key for key, pattern in CONFIG_RULES.items()
                         if key == "public_dev_server" and path.name.startswith("vite.config")
                         and pattern.search(line))
        findings.extend({"path": relative, "line": number, "check": rule, "status": "needs_review"}
                        for rule in rules)
    return findings, False


def audit_project(root: Path):
    findings = []
    paths = set()
    directories = {Path(".")}
    skipped = 0
    truncated = False
    walk_errors = []
    visited = 0
    for directory, dirs, files in os.walk(root, onerror=lambda error: walk_errors.append(error.errno)):
        dirs[:] = sorted(name for name in dirs if name not in SKIP_DIRS
                         and not (Path(directory) / name).is_symlink())
        for name in sorted(files):
            visited += 1
            if visited > MAX_FILES or len(findings) >= MAX_FILES:
                truncated = True
                break
            path = Path(directory) / name
            relative = path.relative_to(root)
            if path.is_symlink() or not path.is_file() or name == ".git":
                skipped += 1
                continue
            if name == "package.json" or _env_name(name):
                directories.add(relative.parent)
            if _env_name(name):
                paths.add(str(relative))
            try:
                matches, ignored = _file_findings(path, str(relative))
            except OSError:
                skipped += 1
                continue
            findings.extend(matches[:MAX_FILES - len(findings)])
            skipped += ignored
        if truncated:
            break

    return {
        "scan": {"truncated": truncated or len(findings) >= MAX_FILES, "skipped_files": skipped,
                 "walk_errors": len(walk_errors)},
        "findings": findings,
        "env_git": _env_git(root, paths, directories),
        "env_audit": {
            "status": "runtime_evidence_required",
            "check": "Verify secret-store or deployment audit settings and events using actor, time and outcome. Never log values.",
        },
    }
