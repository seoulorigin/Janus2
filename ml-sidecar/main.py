import os
import grpc
import time
import logging
import joblib
import numpy as np
import requests
import threading
from collections import deque
from datetime import datetime

from tetragon import events_pb2
from tetragon import sensors_pb2_grpc

SYSCALL_MAP = {
    "sys_enter_read": 0,
    "sys_enter_writev": 20,
    "sys_enter_sched_yield": 24,
    "sys_enter_sendto": 44,
    "sys_enter_recvfrom": 45,
    "sys_enter_sendmsg": 46,
    "sys_enter_setsockopt": 54,
    "sys_enter_gettid": 186,
    "sys_enter_epoll_ctl": 233,
    "sys_enter_newfstatat": 262,
    "sys_enter_epoll_pwait": 281
}

SLACK_WEBHOOK_URL = os.getenv("SLACK_WEBHOOK_URL", "")
WINDOW_SIZE = 5        # 슬라이딩 윈도우 크기: 최근 m번 추론
ALERT_THRESHOLD = 4    # 최근 5번 중 4번 이상 악성 시 알림
ALERT_COOLDOWN = 3600  # 같은 Pod 재알림 방지 시간 (1시간)
MALICIOUS_CLASS = 0    # 악성 클래스 번호 (prediction == 0 이 악성)

logging.basicConfig(level=logging.INFO, format='%(asctime)s - [%(levelname)s] - %(message)s')

def send_slack_alert(pod_name, node_name, namespace, container_name, malicious_count, pattern):
    now = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    message = {
        "text": (
            f"🚨 *크립토재킹 탐지 경보*\n"
            f"• Pod: `{pod_name}`\n"
            f"• Node: `{node_name}`\n"
            f"• Namespace: `{namespace}`\n"
            f"• Container: `{container_name}`\n"
            f"• 탐지 시간: {now}\n"
            f"• 최근 {WINDOW_SIZE}회 추론 중 악성 판단: *{malicious_count}회* (기준: {ALERT_THRESHOLD}회 이상)\n"
            f"• 시스템콜 패턴: `{pattern}`"
        )
    }
    try:
        response = requests.post(SLACK_WEBHOOK_URL, json=message, timeout=5)
        if response.status_code == 200:
            logging.info(f"Slack 알림 전송 성공 (Pod: {pod_name})")
        else:
            logging.error(f"Slack 알림 전송 실패: {response.status_code}")
    except Exception as e:
        logging.error(f"Slack 알림 전송 중 오류: {e}")

def send_slack_alert_async(pod_name, node_name, namespace, container_name, malicious_count, pattern):
    t = threading.Thread(
        target=send_slack_alert,
        args=(pod_name, node_name, namespace, container_name, malicious_count, pattern),
        daemon=True
    )
    t.start()

def connect_and_stream(model):
    target_address = 'localhost:54321'
    backoff = 1
    max_backoff = 64

    total_eval_count = 0
    total_normal_count = 0
    total_mal_count = 0

    process_buffers = {}   # exec_id별 syscall 버퍼 {exec_id: []}
    window_buffers = {}    # 슬라이딩 윈도우 버퍼 {pod_name: deque(maxlen=WINDOW_SIZE)}
    last_alert_time = {}   # 재알림 방지 {pod_name: timestamp}

    while True:
        try:
            channel = grpc.insecure_channel(target_address)
            stub = sensors_pb2_grpc.FineGuidanceSensorsStub(channel)
            request = events_pb2.GetEventsRequest()
            response_iterator = stub.GetEvents(request)

            logging.info("v3.1")
            backoff = 1

            for response in response_iterator:
                try:
                    event_data = None
                    event_type = ""
                    syscall_name = ""

                    if response.HasField("process_tracepoint"):
                        event_data = response.process_tracepoint
                        event_type = "tracepoint"
                        syscall_name = event_data.event if hasattr(event_data, 'event') else "Unknown"
                    elif response.HasField("process_kprobe"):
                        event_data = response.process_kprobe
                        event_type = "kprobe"
                        syscall_name = event_data.function_name if hasattr(event_data, 'function_name') else "Unknown"
                    else:
                        continue

                    node_name = response.node_name or "Unknown"

                    process_info = event_data.process
                    namespace = process_info.pod.namespace if process_info.pod.namespace else "Host"
                    pod_name = process_info.pod.name if process_info.pod.name else "Host"
                    container_name = process_info.pod.container.name if process_info.pod.container.name else "Unknown"
                    exec_id = process_info.exec_id
                    binary_name = process_info.binary

                    if not exec_id or namespace == "Host" or pod_name == "Host":
                        continue

                    logging.info(f"[DEBUG] NS: {namespace} | Pod: {pod_name} | Syscall: {syscall_name} | Binary: {binary_name} | Container: {container_name} | Exec_Id: {exec_id}")

                    syscall_number = None

                    if event_type == "tracepoint":
                        if hasattr(event_data, 'subsys') and event_data.subsys == "syscalls":
                            syscall_number = SYSCALL_MAP.get(syscall_name)
                        elif hasattr(event_data, 'subsys') and event_data.subsys == "raw_syscalls" and syscall_name == "sys_enter":
                            try:
                                extracted_id = event_data.args[0].long_arg
                                if extracted_id in SYSCALL_MAP.values():
                                    syscall_number = extracted_id
                            except Exception:
                                pass
                    elif event_type == "kprobe":
                        syscall_number = SYSCALL_MAP.get(syscall_name)

                    if syscall_number is not None:
                        if exec_id not in process_buffers:
                            process_buffers[exec_id] = []

                        current_buffer = process_buffers[exec_id]
                        current_buffer.append(syscall_number)

                        if len(current_buffer) == 5:
                            input_data = np.array(current_buffer).reshape(1, -1)
                            prediction = model.predict(input_data)[0]

                            total_eval_count += 1
                            meta_str = f"Node: {node_name} | NameSpace: {namespace} | Pod: {pod_name}"

                            # 악성 여부 판단
                            is_malicious = 1 if prediction == MALICIOUS_CLASS else 0

                            # 슬라이딩 윈도우 업데이트
                            if pod_name not in window_buffers:
                                window_buffers[pod_name] = deque(maxlen=WINDOW_SIZE)
                            window_buffers[pod_name].append(is_malicious)
                            malicious_count = sum(window_buffers[pod_name])

                            if is_malicious:
                                total_mal_count += 1
                                logging.warning(f"🚨 [비정상] {meta_str} | 윈도우: {malicious_count}/{len(window_buffers[pod_name])} | Buffer: {current_buffer}")
                            else:
                                total_normal_count += 1
                                logging.info(f"✅ [정상] {meta_str} | 윈도우: {malicious_count}/{len(window_buffers[pod_name])} | Buffer: {current_buffer}")

                            # 슬라이딩 윈도우 알림 조건: 꽉 찼을 때 + 악성 횟수 >= 임계값 + 쿨다운 초과
                            if len(window_buffers[pod_name]) == WINDOW_SIZE and malicious_count >= ALERT_THRESHOLD:
                                now = time.time()
                                last = last_alert_time.get(pod_name, 0)
                                if now - last > ALERT_COOLDOWN:
                                    last_alert_time[pod_name] = now
                                    logging.warning(f"🔔 Slack 알림 발송: Pod {pod_name} | 최근 {WINDOW_SIZE}회 중 악성 {malicious_count}회")
                                    send_slack_alert_async(pod_name, node_name, namespace, container_name, malicious_count, current_buffer[:])

                            current_buffer.clear()

                            # 500회마다 중간 통계
                            if total_eval_count % 500 == 0:
                                logging.info("\n" + "="*60)
                                logging.info(f"📊 [중간 평가] 총 판단 개수: {total_eval_count}개")
                                mal_ratio = (total_mal_count / total_eval_count) * 100
                                if mal_ratio > 50.0:
                                    logging.warning(f"⚠️ [의심] 악성 비율 {mal_ratio:.1f}%")
                                else:
                                    logging.info(f"✅ [안전] 악성 비율 {mal_ratio:.1f}%")
                                logging.info("="*60 + "\n")

                except Exception as e:
                    logging.error(f"이벤트 처리 중 오류: {e}")
                    continue

        except grpc.RpcError as e:
            logging.error(f"gRPC 세션 단절 (상세: {e.details()})")
            time.sleep(backoff)
            backoff = min(backoff * 2, max_backoff)
            process_buffers.clear()

if __name__ == '__main__':
    model_path = 'cryptojacking_dt_model_v2.joblib'
    try:
        dt_model = joblib.load(model_path)
        connect_and_stream(dt_model)
    except KeyboardInterrupt:
        print("\n")
        logging.warning("[시스템 종료]")
        os._exit(0)
    except Exception as e:
        logging.error(f"[모델 로드 실패] 파일 경로와 환경을 다시 확인하십시오: {e}")