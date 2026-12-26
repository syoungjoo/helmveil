# HelmVeil

LLM으로 Helm chart의 보안 오설정을 탐지하기 전에, 설정파일의 민감정보를 가명으로 바꾸는 비식별화 기법입니다. 오설정 판단에 필요한 의미(자격증명의 강도, IP 대역 관계, 스크립트의 명령 구조)는 가명에 남깁니다.

이 저장소에는 구현 코드만 있습니다. 데이터셋, 정답, LLM 응답, 실험 결과, 논문 초안은 포함하지 않습니다.

## 사용법

Python 3.12에서 확인했습니다.

```bash
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
```

`src/`에서 실행합니다. 입력은 `{파일 이름: 내용}`이며, 파일 이름은 `Chart.yaml`, `values.yaml`, `manifests.yaml`(렌더링 결과)을 씁니다.

```python
from proposed import helmveil

files = {'values.yaml': 'db:\n  password: changeme\n  host: 10.1.2.3\n'}
masked, vault = helmveil(files)
print(masked['values.yaml'])                  # LLM에 보낼 내용
print(vault.restore(masked['values.yaml']))   # 대응표로 복원
```

- `vault`는 원래 값을 담고 있으므로 외부로 보내지 마세요.
- `src/common.py`의 `SALT`는 실험 재현용 고정값입니다. 실제로 쓸 때는 비공개 값으로 바꾸세요.

## 파일

| 파일 | 내용 |
|---|---|
| `src/proposed.py` | 제안 기법 HelmVeil |
| `src/baselines.py` | 비교 기법: Netconan 0.15.0, 규칙 기반 기법(미팅 자료를 보고 재구현한 것으로 원래 도구의 코드가 아님) |
| `src/extra.py` | 추가 비교 기법: Troubleshoot 0.135.2의 기본 규칙(공개 실행 파일 사용) |
| `src/common.py` | 위치 기반 치환, YAML 순회, 가명 대응표 |
| `src/sample.py` | 표본 선정(dev 30개, test 100개) |
| `src/label.py` | LLM 두 개의 합의로 민감정보 정답 생성 |
| `src/privacy.py` | 노출률, 과잉 치환, 복원율 평가 |
| `src/detect.py` | Claude Haiku/Sonnet 오설정 탐지 실험 |
| `src/analyze.py`, `src/plot.py` | 신뢰구간 계산, 그림 |
| `src/llm.py` | `claude` CLI 호출과 응답 캐시 |
| `data/neutral_cmds.txt` | 스크립트 노출 판정에서 제외하는 일반 명령어 목록 |

## 실험 재현

데이터셋(`charts.tsv`가 있는 폴더)과 로그인된 `claude` CLI가 필요합니다. Helm 3.16.4와 Trivy 0.77.0, Troubleshoot 0.135.2(`support-bundle`) 실행 파일은 `.tools/helm`, `.tools/trivy`, `.tools/support-bundle`에 둡니다. `label.py`, `detect.py`, `extra.py detect`는 LLM을 호출하므로 사용량이 발생합니다.

```bash
mkdir -p results data/trivy_test
.venv/bin/python src/sample.py <데이터셋 폴더>
ls data/test | xargs -I{} sh -c '.tools/trivy config -q --skip-check-update --misconfig-scanners kubernetes --format json data/test/{} > data/trivy_test/{}.json'
.venv/bin/python src/label.py test
.venv/bin/python src/privacy.py test
.venv/bin/python src/detect.py test raw,raw2,netconan,csl_rule,helmveil,hv_nosem
.venv/bin/python src/extra.py privacy test
.venv/bin/python src/extra.py detect test
.venv/bin/python src/analyze.py
.venv/bin/python src/plot.py
```

## 알려진 한계

- 민감정보를 완전히 가리지 못합니다. 실험에서 자격증명 167건 중 10건이 남았고, 그중 1건은 base64로 인코딩된 개인키였습니다. 전송 전에 비밀값 탐지 도구로 한 번 더 검사하세요.
- 접속 문자열에서 `@` 뒤의 호스트 이름이 남는 경우가 있습니다.
- Secret의 base64 값은 평문으로 복원될 수 있습니다.
- 정답은 LLM의 합의로 만들었으며 사람이 검수하지 않았습니다.
