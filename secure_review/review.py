"""Evidence-driven review of application controls."""

import re
from typing import Literal, TypedDict

from langchain_core.documents import Document
from langchain_core.runnables import RunnableLambda
from langgraph.graph import END, START, StateGraph
from pydantic import BaseModel, Field


Observation = Literal["present", "missing", "unknown"]
Control = Literal[
    "api_authentication", "resource_authorization", "jwt_validation",
    "cookie_csrf", "vue_html_sanitization", "actuator_access", "secret_management",
    "security_logging", "cors", "sql_injection", "ssrf", "file_handling",
    "tls", "command_execution", "deserialization", "deployment", "cookies",
]


class ControlEvidence(BaseModel):
    location: str = Field(min_length=1, max_length=256)
    component: str = Field(min_length=1, max_length=256)
    control: Control
    required: bool | None = None
    observation: Observation = "unknown"
    evidence: str = Field(default="", max_length=1000)


def _document(control, guidance, source):
    return Document(page_content=guidance, metadata={"control": control, "source": source})


REFERENCES = [
    _document("api_authentication",
              "Check the effective SecurityFilterChain, matcher order and authentication rule for the sensitive route.",
              "https://docs.spring.io/spring-security/reference/servlet/authorization/authorize-http-requests.html"),
    _document("resource_authorization",
              "Enforce resource-level access in the backend for the authenticated principal, including owner or tenant scope.",
              "https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/"),
    _document("jwt_validation",
              "Verify the signature and expected issuer, audience and time claims on the backend.",
              "https://docs.spring.io/spring-security/reference/servlet/oauth2/resource-server/jwt.html"),
    _document("cookie_csrf",
              "For automatically attached browser credentials, verify CSRF protection on state-changing requests.",
              "https://docs.spring.io/spring-security/reference/servlet/exploits/csrf.html"),
    _document("vue_html_sanitization",
              "Render untrusted content as text by default. If HTML is required, apply an allowlist sanitizer.",
              "https://vuejs.org/guide/best-practices/security.html"),
    _document("actuator_access",
              "Restrict exposed management endpoints and confirm the effective security filter chain protects them.",
              "https://docs.spring.io/spring-boot/reference/actuator/endpoints.html"),
    _document("secret_management",
              "Keep credentials out of source and configuration literals. Use a secret store and rotate exposed credentials.",
              "https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html"),
    _document("security_logging",
              "Record access outcomes and actors without logging passwords, access tokens, or other secret values.",
              "https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html"),
    _document("cors", "Allow only required origins and review cross-origin credential settings.",
              "https://docs.spring.io/spring-security/reference/servlet/integrations/cors.html"),
    _document("sql_injection", "Use parameterized queries and validate any dynamic identifiers.",
              "https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html"),
    _document("ssrf", "Verify that untrusted destinations are restricted to approved services.",
              "https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html"),
    _document("file_handling", "Validate file type, size and destination, and apply download authorization.",
              "https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html"),
    _document("tls", "Enable certificate and hostname verification for HTTPS connections.",
              "https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html"),
    _document("command_execution", "Use a library API where possible and keep untrusted input separate from commands.",
              "https://cheatsheetseries.owasp.org/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.html"),
    _document("deserialization", "Review whether deserialization accepts untrusted data and restrict supported types.",
              "https://cheatsheetseries.owasp.org/cheatsheets/Deserialization_Cheat_Sheet.html"),
    _document("deployment", "Restrict development and debugging settings to trusted development environments.",
              "https://owasp.org/www-project-top-ten/2017/A6_2017-Security_Misconfiguration"),
    _document("cookies", "Use Secure and HttpOnly for session cookies and review the SameSite policy.",
              "https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html"),
]


class ReviewState(TypedDict, total=False):
    item: ControlEvidence
    references: list[Document]
    report: dict


def _retrieve(control):
    return [doc for doc in REFERENCES if doc.metadata["control"] == control]


retrieve = RunnableLambda(_retrieve)


def collect(state):
    return {"references": retrieve.invoke(state["item"].control)}


def route(state):
    item = state["item"]
    if item.required is False:
        return "not_applicable"
    if item.required is None or item.observation == "unknown" or not item.evidence.strip():
        return "needs_review"
    return "finding" if item.observation == "missing" else "observed"


def report(status):
    def generate(state):
        item = state["item"]
        return {"report": {
            "status": status,
            **item.model_dump(),
            "guidance": [
                {"recommendation": doc.page_content, "source": doc.metadata["source"]}
                for doc in state["references"]
            ],
        }}
    return generate


workflow = StateGraph(ReviewState)
workflow.add_node("collect", collect)
workflow.add_edge(START, "collect")
outcomes = ("not_applicable", "needs_review", "finding", "observed")
for outcome in outcomes:
    workflow.add_node(outcome, report(outcome))
    workflow.add_edge(outcome, END)
workflow.add_conditional_edges("collect", route, {outcome: outcome for outcome in outcomes})
review_graph = workflow.compile()


SCAN_CONTROLS: dict[str, Control] = {
    "api_route": "api_authentication",
    "public_api": "api_authentication",
    "resource_authorization": "resource_authorization",
    "jwt_validation": "jwt_validation",
    "csrf": "cookie_csrf",
    "cors": "cors",
    "vue_html": "vue_html_sanitization",
    "sql_injection": "sql_injection",
    "ssrf": "ssrf",
    "file_handling": "file_handling",
    "env_access": "secret_management",
    "possible_sensitive_logging": "security_logging",
    "insecure_tls": "tls",
    "command_execution": "command_execution",
    "unsafe_deserialization": "deserialization",
    "management_exposure": "actuator_access",
    "management_exposure_empty_profile": "actuator_access",
    "public_dev_server": "deployment",
    "debug_enabled": "deployment",
    "insecure_cookie": "cookies",
    "literal_secret_candidate": "secret_management",
    "private_key_material": "secret_management",
}


def review_scan(report: dict) -> list[dict]:
    """Run one guidance review per detected rule and link it to all matching locations."""
    reviews = {}
    for finding in report["findings"]:
        check = finding["check"]
        if check not in SCAN_CONTROLS:
            continue
        if check not in reviews:
            item = ControlEvidence(location="Static scan", component=check, control=SCAN_CONTROLS[check])
            reviewed = review_graph.invoke({"item": item})["report"]
            reviews[check] = {key: reviewed[key] for key in ("control", "status", "guidance")}
        finding.update(reviews[check])
    return [{"check": check, **reviewed} for check, reviewed in reviews.items()]


_VUE_SIGNALS = re.compile(r"""<!--.*?-->|<script\b[^>]*>.*?</script\s*>|<style\b[^>]*>.*?</style\s*>|<(?P<tag>[A-Za-z][\w.-]*)(?P<attrs>(?:[^<>"']|"[^"]*"|'[^']*')*)>""", re.DOTALL | re.IGNORECASE)
_ATTRIBUTE = re.compile(r"""(?:^|\s)([^\s=/>]+)(?:\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>]+))?""")
_SPRING_SIGNALS = re.compile(
    r'//[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\])*"|'
    r'(?P<auth>\.permitAll\s*\(\s*\)|@PermitAll\b)|'
    r'(?P<csrf>\.csrf\s*\(\s*(?:\w+\s*->\s*\w+\.disable\s*\(|'
    r'\w+::disable|\)\s*\.disable\s*\())',
    re.DOTALL,
)


def _candidate(source_text, offset, control):
    reference, = retrieve.invoke(control)
    return {
        "line": source_text.count("\n", 0, offset) + 1,
        "control": control,
        "status": "needs_review",
        "guidance": reference.page_content,
        "source": reference.metadata["source"],
    }


def vue_html_candidates(template: str):
    """Flag HTML rendering for provenance review without asserting XSS."""
    candidates = []
    for match in _VUE_SIGNALS.finditer(template):
        if match["tag"] is None:
            continue
        for attribute in _ATTRIBUTE.finditer(match["attrs"]):
            if attribute[1] == "v-html":
                candidates.append(_candidate(
                    template, match.start("attrs") + attribute.start(1), "vue_html_sanitization"
                ))
    return candidates


def spring_security_candidates(source: str):
    """Flag explicit public-access rules and common CSRF-disable forms."""
    return [
        _candidate(source, match.start(), "api_authentication" if match["auth"] else "cookie_csrf")
        for match in _SPRING_SIGNALS.finditer(source)
        if match["auth"] or match["csrf"]
    ]
