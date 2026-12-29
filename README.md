<p align="center">
  <img src="assets/readme/hero.svg" alt="JANUS2 — eBPF로 수집한 시스템콜 5개를 결정트리로 판정하고, 악성 판정이 5회 쌓이면 Slack으로 경보한다" width="100%">
</p>

# JANUS2

**쿠버네티스 클러스터 안에서 실행 중인 크립토재킹(암호화폐 채굴) 프로세스를, 커널이 본 시스템콜 호출 순서로 판정한다.**

JANUS2는 노드 커널에 eBPF 프로그램([Tetragon](https://tetragon.io/))을 붙여 정해 둔 시스템콜 11종만 수집한다.
그 이벤트를 gRPC 스트림으로 받아 최근 5개 호출 순서를 특징 벡터로 만들고, 결정트리 모델이 악성 여부를 판정한다.
같은 Pod에서 악성 판정이 5회 쌓이면 Slack으로 경보한다.

> 이미지 스캔은 실행 중인 프로세스가 무엇을 하는지 보지 못한다.
> JANUS2는 컨테이너 안에서 무슨 파일을 들고 있는지가 아니라, **실행되면서 커널에 어떤 순서로 요청을 보내는지**를 본다.

## 왜 필요한가

| 문제 | JANUS2의 대응 |
|---|---|
| 컨테이너 이미지에 채굴 바이너리를 숨기거나 실행 시점에 내려받으면 이미지 스캔을 통과한다 | 이미지가 아니라 **실행 중 시스템콜**을 커널에서 관찰한다 |
| 시스템콜은 초당 수천 건이라 전부 사용자 공간으로 올리면 부하가 크다 | TracingPolicy로 정한 11종만 **커널 안에서 걸러** 이벤트를 만든다 |
| 단일 시스템콜 하나로는 정상 프로그램과 채굴기를 구분하기 어렵다 | 최근 **5개 호출의 순서**를 하나의 행동 지문으로 보고 결정트리로 판정한다 |
| 순간적인 오탐 한 번으로 경보를 보내면 신뢰가 떨어진다 | 같은 Pod에서 **악성 판정 5회**가 쌓여야 Slack으로 보낸다 |

## 아키텍처

<p align="center">
  <img src="assets/readme/architecture.svg" alt="JANUS2 아키텍처: 워크로드 Pod의 시스템콜을 TracingPolicy가 정한 범위에서 Tetragon eBPF가 수집해 gRPC 스트림(:54321)으로 ML 사이드카에 보내고, ML 사이드카가 결정트리 모델로 5개 윈도를 추론해 악성 5회 누적 시 Slack으로 경보한다" width="100%">
</p>

노드마다 **Tetragon**(eBPF)과 **ML 사이드카**(DaemonSet)가 하나씩 뜬다. 둘 다 `hostNetwork`로 노드의 localhost를 공유하므로 사이드카가 `localhost:54321`의 Tetragon gRPC에 바로 붙는다.

### 이벤트 하나가 경보가 되기까지

1. 워크로드 Pod의 프로세스가 시스템콜을 호출한다.
2. **TracingPolicy**가 지정한 11개 tracepoint에서만 **Tetragon**이 이벤트를 만든다.
3. **ML 사이드카**가 `GetEvents` gRPC 스트림을 구독해 이벤트를 받는다(`ml-sidecar/main.py:56-59`).
4. `SYSCALL_MAP`으로 이벤트 이름을 x86_64 시스템콜 번호로 바꿔 `deque(maxlen=5)`에 넣는다(`ml-sidecar/main.py:13-25, 50, 67-69`).
5. 5개가 차면 `(1, 5)` 배열로 결정트리 모델에 넣어 예측한다(`ml-sidecar/main.py:70-72`).
6. 예측이 `1`이면 Pod별 카운터를 올리고, 5의 배수마다 Slack webhook으로 경보를 보낸다(`ml-sidecar/main.py:74-79`).

### 핵심 아이디어

**시스템콜 호출 순서를 행동 지문으로 본다.** XMRig류 채굴기는 `sched_yield`, xmr-stak류는 `epoll_pwait`를 특징적으로 반복한다는 관찰이 정책 파일 주석에 남아 있다(`janus-shield/templates/tracing-policy.yaml:17, 29`).
그래서 특징은 파일 해시나 프로세스 이름이 아니라, 시간 순으로 쌓인 시스템콜 번호 5개다.

## 컴포넌트

### 수집 — Tetragon과 TracingPolicy (`janus-shield/templates/`)

| 파일 | 역할 |
|---|---|
| `tracing-policy.yaml` | `syscalls` 서브시스템의 `sys_enter_*` 11종을 tracepoint로 등록 |
| `daemonset.yaml` | `janus-ml-agent` DaemonSet. `hostNetwork: true`로 노드 localhost의 Tetragon에 접근 |
| `tetragon-values.yaml` | Tetragon Helm 값. gRPC 주소를 `localhost:54321`로 고정하고 `hostPID`·`hostNetwork`·`privileged`를 켠다 |

수집 대상은 `read`, `write`, `poll`, `ioctl`, `sched_yield`, `sendto`, `recvfrom`, `futex`, `epoll_ctl`, `newfstatat`, `epoll_pwait` 11종이다.
같은 이름의 정책을 루트에 실험 단계별로 두었다: `syscall-kprobe-policy.yaml`은 차트 템플릿과 같은 `syscalls` 방식, `janus-tracing-policy.yaml`은 `raw_syscalls/sys_enter`에서 인자 index 4를 필터하는 방식, `janus-tracing-policy-test.yaml`은 필터 없는 시험용이다.

### 판정 — ML 사이드카와 결정트리 (`ml-sidecar/`)

`ml-sidecar/main.py` 한 파일이 gRPC 구독, 슬라이딩 윈도, 추론, 카운터, Slack 전송을 모두 담당한다.

| 파일 | 역할 |
|---|---|
| `main.py` | Tetragon gRPC 스트림 구독 → 5개 윈도 추론 → Slack 경보. 연결이 끊기면 1초부터 64초까지 지수 백오프로 재연결(`main.py:48-49, 83-87`) |
| `cryptojacking_dt_model.joblib` | scikit-learn `DecisionTreeClassifier`. 입력 5개, 클래스 6개(0~5), depth 32, 리프 553개 |
| `interactive_server.py` | 개발용 목업 gRPC 서버. 키보드로 시스템콜 번호를 입력하면 이벤트를 만들어 보낸다. Tetragon 없이 흐름을 볼 때 쓴다 |
| `tetragon/*_pb2*.py` | Tetragon gRPC 규격을 직접 컴파일해 포함 |
| `Dockerfile` | `python:3.12-slim` 기준, `requirements.txt` 설치 후 `python main.py` 실행 |

### 경보 — Slack (`ml-sidecar/main.py:27-44`)

- `SLACK_WEBHOOK_URL` 환경변수로 Incoming Webhook 주소를 받는다.
- 경보 문구에는 Pod 이름, 탐지 시각, 악성 판별 횟수, 시스템콜 패턴 5개가 들어간다.
- 전송 실패는 로그만 남기고 파이프라인은 계속 돈다.

### 배포 — Helm 차트 (`janus-shield/`)

- 차트 이름 `janus-shield`, 버전 `1.0.0`, appVersion `v3.0`.
- 템플릿은 DaemonSet 하나와 TracingPolicy 하나다. 네임스페이스 기본값은 `cl-security`.
- 이미지 기본값은 `janus-ml-sidecar:v3.5`, pullPolicy는 `IfNotPresent`.
- `janus-ml-pod.yaml`, `patch.yaml`은 로컬 minikube 실험용 매니페스트다.

## 저장소 구조

| 경로 | 무엇 |
|---|---|
| `ml-sidecar/` | ML 사이드카 코드, 모델, Dockerfile, 컴파일된 Tetragon protobuf |
| `janus-shield/` | Helm 차트(DaemonSet + TracingPolicy) |
| `tetragon-values.yaml` | Tetragon 설치용 Helm 값 |
| `syscall-kprobe-policy.yaml`, `janus-tracing-policy.yaml`, `janus-tracing-policy-test.yaml` | 실험 단계별 TracingPolicy 변형 |
| `janus-ml-pod.yaml`, `patch.yaml` | minikube 단일 Pod 실험용 매니페스트 |
| `artifacthub-repo.yml` | Artifact Hub 저장소 메타데이터 |
| `assets/readme/` | 이 README의 그림 |

## 지금 상태와 한계

기능 골격은 있지만, 현재 커밋 그대로는 실행 시 바로 멈춘다. 실행 전에 아래를 먼저 확인한다.

| # | 증상 | 원인 |
|---|---|---|
| 1 | 컨테이너가 import 단계에서 죽는다 | `main.py:27`이 `os.getenv`를 쓰는데 `import os`가 없다. `requests`도 `requirements.txt`에 없다 |
| 2 | 이벤트가 와도 탐지가 0건이다 | `main.py:66`은 `subsys == "syscalls"`만 처리하는데, `janus-tracing-policy.yaml`은 `raw_syscalls/sys_enter`를 보낸다. 차트 템플릿(`syscalls/sys_enter_*`)은 코드와 맞는다 |
| 3 | 악성 판정이 일부만 잡힌다 | 모델은 6클래스인데 코드는 `prediction == 1`만 악성으로 본다(`main.py:74`). 학습 스크립트가 없어 라벨 1~5의 의미를 저장소만으로는 확정할 수 없다 |
| 4 | 목업 서버로 추론이 안 된다 | `interactive_server.py:34-35`도 `raw_syscalls/sys_enter`로 이벤트를 만들고, Dockerfile이 이 파일을 이미지에 복사하지 않는다 |
| 5 | gRPC 주소가 파일마다 다르다 | 코드는 `localhost:54321`, DaemonSet 주석은 50051, 목업 서버는 50051과 unix 소켓을 연다 |
| 6 | 경보가 계속 반복된다 | `detection_count`를 리셋하지 않고 5의 배수마다 다시 보낸다(`main.py:75-79`) |
| 7 | arm64 노드에서 오탐이 난다 | `SYSCALL_MAP` 번호가 x86_64 기준이다(`main.py:13-25`) |
| 8 | 차트 버전이 서로 다르다 | Chart `v3.0`, values 이미지 `v3.5`, `patch.yaml` `v1.1`, `janus-ml-pod.yaml` `v1.0` |

모델은 `max_depth=None`, `min_samples_leaf=1`로 학습돼 리프가 553개다. 훈련 데이터와 교차검증 수치가 저장소에 없어 처음 보는 Pod에서의 성능은 확인할 수 없다.

## 라이선스

저장소에 라이선스 파일이 없다. 재사용·배포 전에 저장소 소유자에게 조건을 확인한다.

## 실행

### 1. 준비물

| 무엇 | 왜 |
|---|---|
| Kubernetes 클러스터 (노드 커널에 eBPF 접근 가능) | Tetragon이 각 노드 커널에 eBPF 프로그램을 붙인다 |
| `kubectl`, `helm` (v3) | 차트 설치 |
| `docker` | ML 사이드카 이미지 빌드 |
| Slack Incoming Webhook URL | 경보 수신 |

### 2. 저장소 받고 이미지 빌드

```bash
git clone https://github.com/seoulorigin/Janus2.git
cd Janus2
docker build -t janus-ml-sidecar:v3.5 ml-sidecar
```

minikube를 쓴다면 이미지를 노드가 볼 수 있게 `eval $(minikube docker-env)`를 먼저 실행한 뒤 빌드한다.

> 빌드는 통과하지만 현재 `ml-sidecar/main.py`는 `import os` 누락과 `requests` 미선언으로 실행 직후 죽는다(위 1번). 실행 전에 `import os`를 추가하고 `requests`를 `requirements.txt`에 넣는다.

### 3. Tetragon 설치

```bash
helm repo add cilium https://helm.cilium.io
helm repo update
helm install tetragon cilium/tetragon -n kube-system -f tetragon-values.yaml
```

`tetragon-values.yaml`은 gRPC 주소를 `localhost:54321`로 고정하고 `hostPID`, `hostNetwork`, `privileged`를 켠다.

### 4. ML 사이드카 배포

```bash
helm install janus-shield ./janus-shield -n cl-security --create-namespace
```

이 차트가 `janus-ml-agent` DaemonSet과 TracingPolicy(`janus-tracepoint-exact`, `syscalls` 11종)를 함께 만든다.
루트의 `janus-tracing-policy.yaml`은 코드가 처리하지 않는 형식이므로 따로 적용하지 않는다.

### 5. Slack Webhook 연결

```bash
kubectl set env daemonset/janus-ml-agent -n cl-security \
  SLACK_WEBHOOK_URL='https://hooks.slack.com/services/…'
```

DaemonSet의 Pod 템플릿이 바뀌므로 사이드카가 새 환경변수로 다시 뜬다.

### 6. 잘 되는지 확인

```bash
kubectl -n cl-security logs -f daemonset/janus-ml-agent
```

1. `Tetragon gRPC API 핸드셰이크 성공`이 보이면 Tetragon 연결이 정상이다.
2. `[정상]` 또는 `[탐지]` 로그가 주기적으로 찍히면 이벤트 수집과 추론이 돌고 있다.
3. `gRPC 세션 강제 단절`이 반복되면 3단계 Tetragon과 `localhost:54321` 주소를 확인한다.
4. 경보까지 보려면 악성 판정이 같은 Pod에서 5회 쌓여야 한다.

Tetragon 없이 흐름만 볼 때는 목업 서버를 쓴다. 다만 현재 `main.py`의 필터(`subsys == "syscalls"`)와 목업 서버의 이벤트 형식(`raw_syscalls/sys_enter`)이 달라, 이 조합은 위 4번을 고친 뒤에 동작한다.

```bash
cd ml-sidecar
python interactive_server.py
```
