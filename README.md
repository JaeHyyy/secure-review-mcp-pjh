# Secure Review MCP

Vue + Spring Boot 코드와 공개 의존성을 점검하는 FastMCP 서버입니다.

사용 방법 =>
github에서 받은 프로젝트 폴더에서
```bash
window
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt

mac or Linux
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
```

### Cursor 또는 Claude Desktop 연결 예시

아래의 설치 경로와 샘플 경로를 본인 PC 경로로 바꾸세요. 파이썬 경로는 Windows
가상환경 기준입니다. macOS와 Linux에서는 `.venv/bin/python`을 사용하세요.

```json
Cursor
{
  "mcpServers": {
    "secure-review": {
      "command": "C:/mcp/secure-review-mcp/.venv/Scripts/python.exe",
      "args": ["C:/mcp/secure-review-mcp/server.py"],
      "env": {
          "SECURE_REVIEW_PROJECT_ROOT": "C:/mcp/secure-review-mcp/examples/vue-spring-demo",
          "FASTMCP_CHECK_FOR_UPDATES": "off"
        }
    }
  }
}
```


```json
클로드코드

1. Claude Desktop → 설정 → Developer → Edit Config
보통 %APPDATA%\Claude\claude_desktop_config.json

{
  "mcpServers": {
    "secure-review": {
      "command": "C:/mcp/secure-review-mcp/.venv/Scripts/python.exe",
      "args": ["C:/mcp/secure-review-mcp/server.py"],
      "env": {
        "SECURE_REVIEW_PROJECT_ROOT": "C:/mcp/secure-review-mcp/examples/vue-spring-demo",
        "FASTMCP_CHECK_FOR_UPDATES": "off"
      }
    }
  }
}
```

mcp 설치 후 완전 종료 후
활성화 확인하고 보안 검사 해줘

=========== 여기까지 사용 방법




MCP 클라이언트에서 가상환경 Python을 명령으로, `server.py`의 절대 경로를
인수로 지정하세요. 서버는 표준 입출력으로 연결합니다. 프록시가 필요한 환경에서
클라이언트가 자식 프로세스의 환경을 제한하면 기존 `HTTPS_PROXY`, `HTTP_PROXY`,
`NO_PROXY`, `SSL_CERT_FILE` 등 해당 환경의 프록시·CA 설정을 전달하세요.

| 도구 | 입력과 결과 |
| --- | --- |
| `ping` | 연결 확인 |
| `check_runtime_releases` | `node_version`은 설치된 버전과 같은 Node 메이저의 보안 릴리스를 비교합니다. `temurin_major`는 해당 Eclipse Temurin 공식 릴리스 정보를 조회합니다. Java CVE 적용 여부와 Node 지원 종료 여부는 별도로 확인합니다. |
| `check_dependencies` | `dependencies`에 공개 npm·Maven 패키지의 `ecosystem`, `name`, `version`을 전달합니다. Maven 이름은 `groupId:artifactId` 형식입니다. lockfile 또는 실제 해석된 의존성 목록의 버전을 사용하세요. OSV에 이 세 필드를 전송하므로 내부 패키지명은 넣지 마세요. |
| `review_spring_security` | `source`에 Java 소스를 전달합니다. 명시적 공개 접근 규칙과 일반적인 CSRF 비활성화 패턴을 검토 후보로 표시합니다. 여러 필터 체인의 실제 적용 범위는 별도 확인이 필요합니다. |
| `review_vue_template` | `template`에서 `v-html`을 찾아 입력 출처와 정화 여부를 검토할 위치를 표시합니다. |
| `review_controls` | 인증·리소스 인가·JWT·CSRF·Vue HTML·Actuator에 대한 관찰 근거를 평가합니다. LangChain이 로컬 공식 문서 가이드를 검색하고 LangGraph가 상태를 분기합니다. |

`review_controls` 입력 예시입니다.

```json
{
  "evidence": [
    {
      "location": "SecurityConfig.java:42",
      "component": "GET /api/orders",
      "control": "api_authentication",
      "required": true,
      "observation": "unknown"
    }
  ]
}
```

`generate_summary: true`를 지정하면 샘플링을 지원하는 MCP 클라이언트의 모델로
검색한 가이드와 상태를 요약합니다. 파일 경로와 입력 근거는 샘플링에 전달하지 않습니다.
샘플링 실패 시 구조화된 결과는 그대로 반환합니다.

공지 도구는 호출 때마다 최신 자료를 조회합니다. 정기 실행은 CI 등의 스케줄러에서 호출할 수
있습니다. `source_unavailable`은 조회 실패이며, `no_matches`는 해당 조회의
일치 항목이 없음을 뜻합니다.

## 프로젝트 전체 점검

MCP 프로세스의 작업 디렉터리를 점검할 저장소 루트로 지정하거나
`SECURE_REVIEW_PROJECT_ROOT`에 그 경로를 지정하세요. 클라이언트는 경로 인수 없이
`audit_local_project`를 호출합니다. 설정·소스에서 검토 위치를 찾고, 결과에는 파일 경로와 줄
번호만 담습니다. 빌드 출력과 링크는 건너뛰며, 접근 오류나 스캔 한도가 있으면 결과에
표시합니다.

- **인증·인가** — Spring 공개 접근, 리소스 조회, JWT 처리, CSRF·CORS, Actuator 및 Vite 설정.
- **입력 처리와 민감정보** — Vue HTML 렌더링, SQL 조합, 외부 URL 호출, 파일 처리,
  설정 값의 비밀정보 후보 및 로그 출력 후보. 발견한 위치에서 권한과 입력 흐름을 확인하세요.
- **추가 항목** — TLS 검증 해제, 쿠키 보안 옵션, 디버그 설정, 프로세스 실행, 역직렬화.
- **환경 파일** — 실제 Git 인덱스와 ignore 규칙을 확인합니다. 이미 추적된 파일은
  ignore에 일치하더라도 검토 대상으로 표시합니다. 파일 내용은 결과에 포함하지 않습니다.
  이 검사는 현재 인덱스를 확인하며, 과거 커밋의 유출은 별도로 조사해야 합니다.
- **환경변수 접근 감사** — 코드 내 접근 위치와 값이 로그에 노출될 수 있는 위치를
  표시합니다. 실제 접근 감사는 Secret Manager나 배포 환경에서 확인하세요.
  `review_secret_audit`에 활성화 여부, 접근 이벤트 존재 여부, 이벤트 메타데이터 존재 여부,
  값 기록 여부를 불리언으로 전달하면 리뷰 상태를 반환합니다.

## 정기 공지 조회

`check_java_advisories`는 실제 배포 JDK 공급사의 정확한 CPE로 NVD를 조회합니다.
CVE 후보가 나오면 공급사 공지에서 배포판과 수정 버전을 확인하세요.

```bash
.venv/bin/python -m scripts.check_advisories --node-version 22.0.0 --temurin-major 21
```

이 명령을 CI나 스케줄러에 등록하면 호출마다 최신 데이터를 조회합니다.
`--java-cpe`로 Java CVE 조회를, `--public-dependencies`로 공개 npm·Maven 좌표 목록
(JSON 배열) 조회를 추가할 수 있습니다. 조회 실패는 JSON에 표시되고 종료 코드 1을 반환합니다.

## 폴더 구조와 시연

- `server.py`는 Cursor와 Claude Desktop이 실행하는 MCP 진입점입니다.
- `secure_review/`에는 프로젝트 점검, 보안 공지 조회, 근거 리뷰 코드가 있습니다.
- `scripts/`에는 정기 공지 조회 명령이 있습니다. 저장소 루트에서 실행하세요.
- `examples/vue-spring-demo/`에는 정적 점검용 Vue·Spring 코드와 가짜 설정 값이 있습니다.

MCP 설정의 `SECURE_REVIEW_PROJECT_ROOT`를 `examples/vue-spring-demo`의 절대 경로로
지정한 뒤 `audit_local_project`를 호출하세요. `findings`에 공개 접근 규칙,
Vue HTML 렌더링, 설정 파일의 비밀값 후보가 표시됩니다. 샘플은 파일 검사만으로
시연할 수 있습니다. `.env` Git 검사를 함께 보려면 설정을 실제 Git 저장소 루트로
지정하세요.

### 한 번에 보안 점검하기

Cursor 또는 Claude의 채팅에서 “보안 검사해 줘”라고 요청하면 `audit_local_project`가
정적 점검을 실행하고, 발견한 항목에 LangChain의 보안 가이드와 LangGraph의 검토 상태를
붙입니다. MCP 샘플링을 지원하는 클라이언트에서는 같은 호출로 근거 기반 모델 요약까지
반환합니다. 샘플링을 사용할 수 없는 경우에도 파일 위치와 가이드 출처를 반환하므로
채팅 모델이 그 결과를 근거로 설명할 수 있습니다. 응답의 `summary_status`로 서버에서
요약이 생성됐는지 확인하세요. 샘플링 요청에는 파일 경로, 코드, 비밀값을 보내지 않습니다.
