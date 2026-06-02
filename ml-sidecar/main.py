import grpc
import time
import logging
import joblib
import numpy as np
import os

# 캡슐화된 tetragon 패키지 내부에서 통신 및 데이터 구조체 모듈 호출
from tetragon import events_pb2
from tetragon import sensors_pb2_grpc

SYSCALL_MAP = {
    "sys_enter_read": 0,
    "sys_enter_poll": 7,
    "sys_enter_writev": 20,
    "sys_enter_access": 21,
    "sys_enter_sched_yield": 24,
    "sys_enter_sendto": 44,
    "sys_enter_recvfrom": 45,
    "sys_enter_sendmsg": 46,
    "sys_enter_setsockopt", 54,
    "sys_enter_gettid": 186,
    "sys_enter_epoll_ctl": 233,
    "sys_enter_newfstatat": 262,
    "sys_enter_epoll_pwait": 281
}

logging.basicConfig(level=logging.INFO, format='%(asctime)s - [%(levelname)s] - %(message)s')

# ★ 감시할 타겟 네임스페이스 설정
TARGET_NAMESPACE = "test"

def connect_and_stream(model):
    target_address = 'localhost:54321'
    backoff = 1
    max_backoff = 64

    total_eval_count = 0
    total_normal_count = 0
    total_mal_count = 0
    
    # 프로세스(exec_id)별 독립 5-gram 버퍼
    process_buffers = {}

    while True:
        try:
            channel = grpc.insecure_channel(target_address)
            stub = sensors_pb2_grpc.FineGuidanceSensorsStub(channel)
            request = events_pb2.GetEventsRequest()
            
            response_iterator = stub.GetEvents(request)

            # 이미지 버전 확인용
            logging.info("v2.1.1")
            
            backoff = 1 

            for response in response_iterator:
                # -------------------------------------------------------------
                # 1. 이벤트 타입 판별 및 데이터 추출 (Tracepoint & Kprobe 통합)
                # -------------------------------------------------------------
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
                    # kprobe는 function_name 필드에 함수명이 들어옵니다 (예: sys_openat)
                    syscall_name = event_data.function_name if hasattr(event_data, 'function_name') else "Unknown"
                else:
                    # 우리가 추적하지 않는 다른 이벤트(프로세스 시작/종료 등)는 무시
                    continue

                # -------------------------------------------------------------
                # 2. 메타데이터 파싱
                # -------------------------------------------------------------
                process_info = event_data.process
                node_name = response.node_name or "Unknown-Node"
                
                # 네임스페이스, 파드, 컨테이너 이름 추출
                namespace = process_info.pod.namespace if process_info.pod.namespace else "Host"
                pod_name = process_info.pod.name if process_info.pod.name else "Host-Process"
                container_name = process_info.pod.container.name if process_info.pod.container.name else "Unknown-Container"
                
                exec_id = process_info.exec_id
                binary_name = process_info.binary 

                if not exec_id or namespace == "Host" or pod_name == "Host-Process":
                    continue

                
                # -------------------------------------------------------------
                # 3. 타겟 필터링
                # -------------------------------------------------------------
                if namespace != TARGET_NAMESPACE:
                    continue

                # ★ 디버그 데이터 출력 (이 부분이 드디어 팍팍 찍힐 겁니다!)
                print(f"\n[DEBUG] NS: {namespace} | Pod: {pod_name} | Syscall: {syscall_name} | Binary: {binary_name}", flush=True)


                # -------------------------------------------------------------
                # 4. 시스템 콜 번호 추출 로직
                # -------------------------------------------------------------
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
                    # Kprobe 이벤트는 이름 자체로 매핑을 시도합니다.
                    syscall_number = SYSCALL_MAP.get(syscall_name)

                # -------------------------------------------------------------
                # 5. ML 버퍼링 및 추론
                # -------------------------------------------------------------
                if syscall_number is not None:
                    
                    if exec_id not in process_buffers:
                        process_buffers[exec_id] = []
                    
                    current_buffer = process_buffers[exec_id]
                    current_buffer.append(syscall_number)
    
                    if len(current_buffer) == 5:
                        input_data = np.array(current_buffer).reshape(1, -1)
                        prediction = model.predict(input_data)[0]

                        total_eval_count += 1
        
                        meta_str = f"노드:{node_name} | NS:{namespace} | 파드:{pod_name} | 프로세스:{binary_name}"
                        
                        if prediction == 0: 
                            total_mal_count += 1
                            logging.warning(f"🚨 [악성탐지] {meta_str} | 버퍼:{current_buffer}")
                        else:
                            total_normal_count += 1
                            logging.info(f"✅ [정상] {meta_str} | 버퍼:{current_buffer}")
                        
                        current_buffer.clear()

                        # 1000개 단위 리포트
                        if total_eval_count % 1000 == 0:
                            logging.info("\n" + "="*60)
                            logging.info(f"📊 [중간 평가 리포트] 분석된 타겟 파드({TARGET_NAMESPACE}) 5-gram: {total_eval_count}개")
                            mal_ratio = (total_mal_count / total_eval_count) * 100
                            if mal_ratio > 10.0:
                                logging.warning(f"⚠️ [상태: 심각] 악성 비율 {mal_ratio:.1f}%")
                            else:
                                logging.info(f"✅ [상태: 안전] 악성 비율 {mal_ratio:.1f}%")
                            logging.info("="*60 + "\n")

        except grpc.RpcError as e:
            logging.error(f"gRPC 세션 단절 (상세: {e.details()})")
            time.sleep(backoff)
            backoff = min(backoff * 2, max_backoff)
            process_buffers.clear()

if __name__ == '__main__':
    logging.info("Project Janus - eBPF 기반 ML 탐지 엔진 구동")
    model_path = 'cryptojacking_dt_model_v2.joblib' 
    try:
        dt_model = joblib.load(model_path)
        connect_and_stream(dt_model)
    except KeyboardInterrupt:
        print("\n")
        logging.warning("🛑 [시스템 종료] 사용자에 의해 강제 종료되었습니다 (Ctrl+C).")
        os._exit(0)
    except Exception as e:
        logging.error(f"모델 로드 실패. 파일 경로와 환경을 다시 확인하십시오: {e}")