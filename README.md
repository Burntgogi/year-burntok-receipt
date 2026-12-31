<h1 align="center">year-burntok-receipt:<br>올해 태운 AI 토큰 영수증을<br>연간 웹앱과 포스터로 뽑습니다.</h1>

<p align="center">
  로컬과 여러 머신에 분산된 코딩 에이전트 로그를 모아<br>
  개인 소장용(Private)과 웹 공개용(Public) 연간 인포그래픽을 만듭니다.
</p>

<p align="center">
  <a href="pyproject.toml"><img src="https://img.shields.io/badge/python-3.11%2B-315BFF" alt="Python 3.11 이상"></a>
  <a href="#지원-하네스와-작동-원칙"><img src="https://img.shields.io/badge/harnesses-7_built--in-2f80ed" alt="내장 하네스 7종"></a>
  <a href="#결과-예시"><img src="https://img.shields.io/badge/output-web_%2B_poster-0d9488" alt="산출물: 인터랙티브 웹앱 + 4:5 포스터"></a>
  <a href="#공개-안전성과-검증"><img src="https://img.shields.io/badge/privacy-triple_gate-8a78d6" alt="3중 공개 검증 게이트"></a>
  <a href="#확인한-범위"><img src="https://img.shields.io/badge/tests-62_passed-3aa675" alt="회귀 테스트 62종 통과"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-SE--PL--P--1.2-blue" alt="라이선스: SE-PL-P-1.2"></a>
</p>

<p align="center">
  <strong>한국어</strong> · <a href="README.en.md">English</a> ·
  <a href="#결과-예시">결과 예시</a> · <a href="#에이전트에게-전달하는-방법">에이전트 사용법</a> ·
  <a href="#직접-실행과-설정">직접 실행</a> · <a href="#확인한-범위">확인한 범위</a>
</p>

중앙 세션 인덱스가 없어도 동작합니다. Claude Code, Codex, OpenCode, Gemini CLI, Cursor, Antigravity, Pi의 로그를 읽기 전용으로 수집해 단일 HTML 인터랙티브 웹앱과 1600×2000 포스터 PNG를 생성합니다. 집계·중복 제거·비식별 투영·누출 검사는 모두 결정적 Python 코어가 담당하고, 코딩 에이전트는 탐지 확인과 실행 순서만 조율합니다.

이 저장소를 클론한 뒤 사용 중인 코딩 에이전트에게 아래 문구를 그대로 전달하세요.

```text
이 저장소의 AGENTS.md를 따라 내 2026년 AI 연말결산 인터랙티브 웹앱과 포스터 PNG(개인 소장용 private + 웹 공개용 public)를 만들어 줘.
aiyear doctor --json과 aiyear discover --year 2026 --json부터 실행해 탐지된 하네스·원격 후보를 보여 주고, 내가 추가로 쓰는 하네스가 있는지 먼저 물어봐 줘. 추가 언급이 없더라도 허용된 범위 안에서 AI 하네스 흔적을 읽기 전용(원문 비접촉, 구조 확인은 --shape-only만 사용)으로 점검한 뒤 진행하고, 세션 원문이나 private 실명 출력은 절대 읽거나 인용하지 마.
```

## 결과 예시

실제 사용자 데이터 없이 합성 샤드로 생성한 공개판(Public) 예시입니다. 이미지를 누르면 1600×2000 원본 크기로 볼 수 있습니다.

<p align="center">
  <a href="examples/demo/poster.png"><img src="examples/demo/poster.png" alt="합성 데이터로 생성한 aiyear 공개판 4:5 스위스 에디토리얼 포스터. 연간 토큰, 365일 활동 매트릭스, 24시간 리듬, 토큰 구성 리본, 하네스·모델·스킬과 132px 고정 폭 블러 프로덕션을 포함한다." width="720"></a>
</p>

| 산출물 | 설명 | 예시 파일 |
| --- | --- | --- |
| 인터랙티브 웹앱 | 단일 정적 HTML(외부 요청 0건), Paper/Ink 테마, 한/영 전환, 일·주·누적 크로스페이드, 월 브러시, 2단 확대 토큰 리본, 하네스 FLIP 순위 전환, 프로덕션 아코디언 | [index.html](examples/demo/index.html) |
| 4:5 포스터 | 1600×2000 PNG(메타 청크 0건) + 단일 HTML 원본, 공개판 프로젝트명 132px 고정 폭 블러 | [poster.png](examples/demo/poster.png) · [poster.html](examples/demo/poster.html) |
| 공개 검증 매니페스트 | 양성 토큰 검증·비간섭 검사·SHA-256 해시 통과 기록 | [VERIFIED.json](examples/demo/VERIFIED.json) |

`examples/demo/index.html`을 내려받아 브라우저에서 바로 열어 동작을 확인할 수 있습니다.

## 에이전트에게 전달하는 방법

공통 지침은 루트의 [AGENTS.md](AGENTS.md) 한 곳에만 둡니다. 하네스별 진입 파일은 모두 `AGENTS.md`를 가리키는 얇은 포인터입니다.

```text
AGENTS.md                  # 유일한 에이전트 실행 계약
CLAUDE.md                  # Claude Code용 포인터
GEMINI.md                  # Gemini CLI / Antigravity용 포인터
.cursor/rules/aiyear.mdc   # Cursor용 포인터
skills/aiyear/SKILL.md     # 스킬 로더용 래퍼
```

### 1. 저장소 준비

```bash
git clone https://github.com/Burntgogi/year-burntok-receipt.git
cd year-burntok-receipt
pip install -e .
```

Python 3.11 이상이 필요합니다. 핵심 런타임 의존성은 표준 라이브러리와 Windows용 `tzdata`뿐입니다. 설치 후 CLI는 `burntok` 또는 `aiyear` 둘 다 같은 명령으로 동작합니다.

### 2. 상황별 에이전트 전달 문구

원하는 시나리오에 맞춰 아래 문구를 그대로 복사해 에이전트 세션에 입력하세요.

| 상황 | 에이전트에게 전달할 문구 |
| --- | --- |
| 자동 탐지로 바로 제작 | `이 저장소의 AGENTS.md를 따라 내 2026년 AI 연말결산 웹앱과 포스터(private + public)를 만들어 줘. aiyear doctor --json과 aiyear discover --year 2026 --json을 실행해 탐지 결과를 보여 주고 추가 하네스 유무를 물어봐 줘. 없더라도 허용된 AI 설정 경로에서 흔적을 메타데이터·--shape-only로만 확인한 뒤 진행해 줘.` |
| 내 환경 정보를 미리 주고 제작 | `AGENTS.md를 따라 2026년 AI 연말결산을 만들어 줘. 주로 쓴 하네스는 [Codex, Claude Code], 타임존은 Asia/Seoul, 프로필은 [표시명 / @핸들]이야. 공식 웹 대시보드 수치가 있으면 aiyear.toml에 반영해 줘(저장소 밖 ~/.aiyear/2026/에 생성).` |
| 여러 대 PC 기록 합산 | `AGENTS.md를 따라 내 2026년 AI 연말결산을 만들어 줘. 다른 PC에서 뽑아 온 샤드 폴더(./aiyear-export)를 먼저 aiyear import로 병합한 뒤 로컬 기록과 함께 빌드해 줘.` |
| 제로-PII 데모로 먼저 확인 | `개인 데이터에 접근하지 말고 aiyear demo --json만 실행해서 웹앱과 포스터가 정상 생성되는지 확인해 줘.` |
| 미분류 모델 확인 후 허용 | `aiyear models --year 2026 --json으로 OTHER-MODEL로 가려진 항목을 확인하고, 내가 승인한 공개 모델명만 ~/.aiyear/2026/aiyear.toml의 [public] allow_models에 넣어 재빌드해 줘.` |

### 3. 에이전트가 따라야 하는 계약

에이전트는 산문을 임의로 해석하지 않고 `aiyear` CLI가 출력하는 `NEXT` JSON과 종료코드만 따릅니다.

| 종료코드 | 상태 | 에이전트 동작 |
| ---: | --- | --- |
| `0` | `PASS` | 다음 명령 실행 또는 비식별 요약 보고 |
| `10` | `CONFIRM_REQUIRED` | 사용자 확인 요청(1위 모델이 `OTHER-MODEL`로 분류된 경우 등) |
| `12` | `PARTIAL` | 누락 범위(브라우저 미설치, 미지원 하네스 등)를 그대로 보고 |
| `20` | `FAIL` | 공개 승격 중단. 우회 스크립트나 HTML 수동 편집 금지 |
| `30` | `BLOCKED` | 환경 오류 또는 0건 데이터. `doctor` 진단 보고 후 종료 |

에이전트는 세션 원문을 `cat`으로 읽지 않습니다(과거 대화 속 간접 프롬프트 인젝션 차단). 또한 `.ssh`·`.aws`·`.gnupg`·브라우저 프로필·`.env`는 탐색에서 하드 차단합니다. 알 수 없는 로그 구조는 값이 마스킹된 `aiyear inspect --shape-only <경로>`로만 확인합니다.

## 직접 실행과 설정

에이전트 없이 터미널에서 직접 실행할 수도 있습니다.

```bash
# 1. 환경 점검 (Python, tzdata, Chrome/Edge, 외부 작업공간 격리)
burntok doctor --json      # 또는 aiyear doctor --json

# 2. 합성 데이터 데모 (개인정보 접근 0건)
burntok demo --out ./demo-out

# 3. 자동 탐지 후 2026년 개인판 + 공개판 동시 빌드
burntok discover --year 2026
burntok run --year 2026 --yes

# 4. 콜드스토리지·분리 보관 로그가 있다면 --extra-root로 보강 (반복 가능)
burntok run --year 2026 --extra-root codex=/path/to/CodexColdStorage --yes
# 다계정 형제 프로필(~/.codex-*) 자동 포함을 끄려면 --no-sibling-profiles 추가
```

결과물은 저장소 **바깥**의 `AIYEAR_HOME`(기본 `~/.aiyear/<연도>/`, 권한 `0700`)에 생성됩니다.

- 개인 소장용: `~/.aiyear/2026/dist/private/` (`index.PRIVATE.html`, `poster.PRIVATE.png`)
- 웹 공개용: `~/.aiyear/2026/dist/public/` (`index.html`, `poster.html`, `poster.png`, `VERIFIED.json`)

<details>
<summary>설정 파일(aiyear.toml) 작성 예시 보기</summary>

명시 설정이 필요하면 [aiyear.example.toml](aiyear.example.toml)을 `~/.aiyear/2026/aiyear.toml`로 복사해 편집한 뒤 `aiyear run --config ~/.aiyear/2026/aiyear.toml`로 실행합니다. 설정 파일은 저장소 안이 아니라 `AIYEAR_HOME`에 둡니다.

```toml
year = 2026
timezone = "Asia/Seoul"
discovery = "augment" # auto | augment | only

[profile]
display_name = "Developer"
handle = "@developer"
tagline = "Annual AI workflow ledger"

[harnesses]
include = ["codex", "claude_code", "opencode", "gemini_cli"]
exclude = []

[paths]
# 콜드스토리지·이동 보관 로그 경로 (드라이브 루트·홈 루트 자체는 차단)
# codex = ["H:/Harness-Sessions/Codex", "/mnt/archive/CodexColdStorage"]
# claude_code = ["/custom/claude-config/projects"]
# opencode = ["H:/Harness-Sessions/OpenCode/opencode.db"]
# antigravity = ["/custom/antigravity/conversations"]
# pi = ["/custom/pi/agent/sessions"]

[public]
# 표준 문법 밖의 신규 공개 모델명·스킬명을 수동 허용할 때만 추가 (스킬은 기본 SKILL-01..10 비식별화)
allow_models = []
allow_skills = []

# 공식 웹 대시보드 수치 (겹치지 않음이 확인될 때만 합산, 아니면 병치 대조)
# [[official]]
# id = "dashboard-primary"
# provider = "openai"
# harness = "codex"
# metric = "total_tokens"
# value = 1200000000
# display = "1.20B"
# precision = "rounded"
# unit_step = 10000000
# covers_harnesses = ["codex"]
# disjoint_from_local = false
# as_of = "2026-12-15"
```

</details>

### 여러 대 PC 합산 (오프라인 임포트) 및 누락 보강

추가 머신의 로그 원문을 복사하지 않고, 원문 0바이트 샤드만 추출해 메인 머신으로 가져옵니다.

```bash
# 추가 머신에서 실행 (원문 0바이트; --no-identity 추가 시 프로젝트 경로·이름 파일도 생략)
# 같은 --out 폴더에 다시 실행하면 이전 샤드를 비우고 새로 씁니다.
# --machine-id를 주면 같은 머신의 재수출을 임포트할 때 이전 샤드를 안전하게 교체합니다.
python -m aiyear.probe --offline --no-identity --machine-id laptop --year 2026 \
  --extra-root codex=/path/to/CodexColdStorage \
  --extra-root opencode=/path/to/opencode.db \
  --extra-root claude_code=/path/to/claude/projects \
  --out ./aiyear-export/

# 메인 머신에서 병합 후 빌드
aiyear import ./aiyear-export/ --year 2026
aiyear run --year 2026 --yes
# (--skip-collect는 로컬 재수집만 건너뛰고 AIYEAR_HOME/shards 안의 모든 샤드를 병합합니다.
#  가져온 샤드만으로 빌드하려면 새 --home 경로를 지정하세요.)
```

> **집계 한계와 사용자 보정 안내**: 모든 수치는 **수집된 로컬 및 가져온 로그 기준**입니다. 삭제·회전된 초기 로그, 미연결 기기, 웹·클라우드 실행분은 자동으로 복원할 수 없으므로 결과물 각주에 제외 사실을 명시합니다. 빠진 기록이 있다면 `--extra-root` / `aiyear.toml [paths]`(콜드스토리지), 오프라인 `probe`+`import`(다른 기기), `[[official]]`(공식 웹 대시보드 대조)로 직접 보강하세요. 단, 여러 머신의 로그를 한곳에 모아 둔 콜드스토리지와 그 머신들의 개별 오프라인 임포트분을 동시에 합치면 호스트 간 중복 제거가 제한되므로 한쪽만 포함하세요.

## 지원 하네스와 작동 원칙

| 하네스 | 기본 탐지 경로 (+ WSL 파일시스템) | 수집 형식 |
| --- | --- | --- |
| `codex` | `~/.codex/{sessions,archived_sessions}`, `$CODEX_HOME`, 다계정 형제 프로필 `~/.codex-*` (`--no-sibling-profiles`로 해제) | `.jsonl` · `.jsonl.zst` · `.zst` (`session_meta`, `token_count`, 도구 호출) |
| `claude_code` | `~/.claude/projects`, `$CLAUDE_CONFIG_DIR/projects` | JSONL (`user`, `assistant` usage, 구조화 `tool_use`/`Skill`) |
| `opencode` | `~/.local/share/opencode` | SQLite(`opencode.db`, Online Backup API) + 레거시 JSON |
| `gemini_cli` | `~/.gemini/tmp/**/chats` | 세션 JSON (`messages[]`, `tokens`, `toolCalls`) |
| `cursor` | `~/.cursor`, `%APPDATA%/Cursor` | 에이전트 트랜스크립트 JSONL |
| `antigravity` | `~/.gemini/antigravity/{conversations,brain}`, `~/.gemini/antigravity-cli/conversations` | SQLite(`*.db`, Online Backup API) + `brain/*` `cascade_id` 중복 제거 세션 메타데이터 (`tokens=False`) |
| `pi` | `~/.pi/agent/sessions`, `$PI_CODING_AGENT_DIR/sessions` | JSONL v3 (`session`, `message` usage, `compaction`, 도구 호출) |

- **추가 AI 하네스 흔적 탐지**: 내장 7종 외에 `aider`, `continue`, `windsurf`, `cline`, `roo_code`, `goose`, `amp`, `omp`, `vibe`의 설정 디렉터리와 바이너리 존재를 읽기 전용으로 함께 탐지해 `detected_uncollected`로 보고합니다(대화 원문 읽기 없음).
- **단일 시간대 파생**: 모든 이벤트는 UTC로 저장하고, 일·월·요일·시간 통계는 `timezone` 하나에서만 계산합니다.
- **중복·누적 정규화**: `--resume`/fork 복제 메시지와 WSL `/mnt/c` 이중 경로는 이벤트 키 `k` 합집합으로 제거합니다. 누적 카운터 리셋과 비정상 이월은 코어 한 곳에서 정규화합니다.
- **동적 모델 정규화**: 특정 연도 모델 목록을 고정하지 않습니다. 사용자 로그의 모델명에서 Bedrock ARN 계정 ID와 스냅샷 날짜 꼬리를 제거한 뒤 벤더 접두·표준 어휘 문법으로 통과시키고, 사내 배포명·미지 문자열은 `OTHER-MODEL-01..n`으로 격리합니다.

## 공개 안전성과 검증

| 방어 계층 | 동작 |
| --- | --- |
| 외부 작업공간 격리 | 샤드·HMAC 키·라벨·개인판은 저장소 밖 `AIYEAR_HOME`에 생성. Git 저장소 내부 지정 시 실행 거부 |
| 허용목록 독립 투영 | 개인판 HTML을 치환·CSS 블러하지 않고, 별도 서브프로세스가 허용 필드만 받아 공개판 렌더링 |
| Zero-Glyph 고정 폭 블러 | 공개판 DOM과 PNG에 프로젝트 실명이 존재하지 않으며 모든 블러 바가 정확히 `132px`(분산 0) |
| 3중 공개 검증 게이트 | ① 양성 토큰 검증(일반어 `web`/`claude` 오탐 0건) ② 비간섭 검사(실명 변조 시 출력 바이트 동일) ③ 카나리아·경로·IPv4/축약 IPv6·한글 조사 결합(`Project에서`)·PNG 메타 청크 스캔 |
| 원자적 승격 | 검증 `PASS` 시에만 임시 디렉터리에서 `dist/public/`으로 원자적 rename 및 `VERIFIED.json` 생성 |

웹에 배포할 때는 `VERIFIED.json`이 `"result": "PASS"`인 `AIYEAR_HOME/dist/public/` 폴더만 별도 정적 호스팅 저장소나 Cloudflare Pages·GitHub Pages에 올리세요. `dist/private/`와 `shards/`는 커밋하지 마세요.

## 확인한 범위

- **자동 회귀 테스트 62종** ([tests/test_pitfalls.py](tests/test_pitfalls.py)): 기존 33종에 더해 Codex 혼합 `last-only`+누적·동일 초 다중 `ordinal`·초기/리셋 pending 정산·상속 첫 누적값 격리·복제 혼합 prefix 중복 제거·루트 리셋 키·`2.0.x`/`2.1.x` 샤드 혼용 차단·다중 프레임 및 1/5바이트 잘림 `.zst` 검출, `contracts/public_registry.toml` 일치, 공개 스킬 기본 `SKILL-NN`·12자리 숫자 별칭 우회·폐쇄형 스칼라 타입/`additionalProperties`·변조 하네스 라벨 차단, Linux/macOS/Windows 브라우저(Beta 포함)·중간 `.env.*`·중간 심링크 조상·`inspect --shape-only` 폐쇄 허용목록, Antigravity `conversations/*.db`+`brain/*` `cascade_id` 중복 제거·내부 시각 우선·무관 DB 배제·`mtime` 폴백 경고, Pi JSONL v3(`cacheWrite`·compaction·fork·무관 세션 ID 격리·`1e999`/문자열/불일치 `totalTokens`), 포함 관계 반영 순서 독립 충돌 해소, 다중 ephemeral 경고·`--no-identity` 신원 정리·재수출 미포함 하네스 정리·오프라인 경고 보존·0건 `BLOCKED` 경고 보존, Gemini 4조합/Cursor `total` 대조·`weak` dedup, OpenCode 스냅샷 경고 경로 제거·전파, SQLite 쓰기 PRAGMA 차단을 통과했습니다.
- **렌더링·실데이터·CI 확인**: GitHub Actions 매트릭스(`ubuntu`/`macos`/`windows` × Python 3.11/3.13) 6/6 통과, 로컬 다중 PC 실측 검증(Codex v0.1.1 정확도 99.96%), 합성 데모 1600×2000 PNG(메타 청크 0건)와 Playwright 16개 조합(1440/390 × Paper/Ink × ko/en, 콘솔 오류·외부 요청·가로 넘침 0건)을 확인했습니다.
- **아직 확인하지 않은 범위**: SSH 원격 자동 수집, 선언형 `.toml` 어댑터, 웹 Export ZIP 임포트, 호스트 간 교차 중복 제거(오프라인 임포트)는 차기 범위입니다.

## 라이선스

[SE-PL-P-1.2 라이선스](LICENSE)로 배포합니다.

## 문서

[AGENTS.md](AGENTS.md) · [SECURITY.md](SECURITY.md) · [수집 가이드](docs/COLLECTION.md) · [프라이버시 아키텍처](docs/PRIVACY.md) · [알려진 함정 14선](docs/PITFALLS.md) · [지표 정의](contracts/metrics.md) · [예시 설정](aiyear.example.toml)
