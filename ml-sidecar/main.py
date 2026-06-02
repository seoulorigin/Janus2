import grpc
import time
import logging
import joblib
import numpy as np
import os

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
    "sys_enter_setsockopt": 54,
    "sys_enter_gettid": 186,
    "sys_enter_epoll_ctl": 233,
    "sys_enter_newfstatat": 262,
    "sys_enter_epoll_pwait": 281
}

logging.basicConfig(level=logging.INFO, format='%(asctime)s - [%(levelname)s] - %(message)s')

def connect_and_stream(model):
    target_address = 'localhost:54321'
    backoff = 1
    max_backoff = 64

    total_eval_count = 0
    total_normal_count = 0
    total_mal_count = 0
    
    process_buffers = {}

    while True:
        try:
            channel = grpc.insecure_channel(target_address)
            stub = sensors_pb2_grpc.FineGuidanceSensorsStub(channel)
            request = events_pb2.GetEventsRequest()
            response_iterator = stub.GetEvents(request)

            # 이미지 버전 확인용
            logging.info("v2.2.3")
            
            backoff = 1 # 왜 있는거지?

            for response in response_iterator:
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
                    # 우리가 추적하지 않는 다른 이벤트(프로세스 시작/종료 등)는 무시
                    continue

                node_name = response.node_name or "Unknown"

                process_info = event_data.process
                namespace = process_info.pod.namespace if process_info.pod.namespace else "Host"
                pod_name = process_info.pod.name if process_info.pod.name else "Host"
                container_name = process_info.pod.container.name if process_info.pod.container.name else "Unknown"
                exec_id = process_info.exec_id
                binary_name = process_info.binary 

                # 혹시 모를 대비
                if not exec_id or namespace == "Host" or pod_name == "Host":
                    continue

                # 디버그용 로그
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
                    # Kprobe 이벤트는 이름 자체로 매핑을 시도합니다.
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
                        
                        if prediction == 0: 
                            total_mal_count += 1
                            logging.warning(f"🚨 [비정상] {meta_str} | Buffer: {current_buffer}")
                        else:
                            total_normal_count += 1
                            logging.info(f"✅ [정상] {meta_str} | Buffer: {current_buffer}")
                        
                        current_buffer.clear()

                        if total_eval_count % 500 == 0:
                            logging.info("\n" + "="*60)
                            logging.info(f"📊 [중간 평가] 총 판단 개수: {total_eval_count}개")
                            mal_ratio = (total_mal_count / total_eval_count) * 100
                            if mal_ratio > 50.0:
                                logging.warning(f"⚠️ [의심] 악성 비율 {mal_ratio:.1f}%")
                            else:
                                logging.info(f"✅ [안전] 악성 비율 {mal_ratio:.1f}%")
                            logging.info("="*60 + "\n")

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