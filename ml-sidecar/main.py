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
    "sys_enter_write": 1,
    "sys_enter_poll": 7,
    "sys_enter_ioctl": 16,
    "sys_enter_sched_yield": 24,
    "sys_enter_sendto": 44,
    "sys_enter_recvfrom": 45,
    "sys_enter_futex": 202,
    "sys_enter_epoll_ctl": 233,
    "sys_enter_newfstatat": 262,
    "sys_enter_epoll_pwait": 281
}

# 실무 디버깅용 로그 포맷팅 설정
logging.basicConfig(level=logging.INFO, format='%(asctime)s - [%(levelname)s] - %(message)s')

def connect_and_stream(model):
    # K8s 호스트 네트워크나 사이드카에서 Tetragon gRPC 포트에 접근하기 위한 주소
    target_address = 'localhost:54321'
    backoff = 1
    max_backoff = 64

    total_eval_count = 0
    total_normal_count = 0
    total_mal_count = 0
    
    # ★ 핵심: 프로세스(exec_id)별로 독립적인 5-gram 버퍼를 관리하는 딕셔너리
    process_buffers = {}

    while True:
        try:
            logging.info(f"Tetragon gRPC 엔드포인트({target_address}) 연결 수립 시도 중...")
            
            # gRPC 채널 및 Stub 생성
            channel = grpc.insecure_channel(target_address)
            stub = sensors_pb2_grpc.FineGuidanceSensorsStub(channel)
            request = events_pb2.GetEventsRequest()
            
            # Server Streaming RPC 호출
            response_iterator = stub.GetEvents(request)
            logging.info("Tetragon gRPC API 핸드셰이크 성공. 실시간 분류 파이프라인 개통 완료.")

            logging.info("v1.6.7 (raw_syscalls 패치 버전)")
            
            backoff = 1 

            for response in response_iterator:

                if response.HasField("process_tracepoint"):
                    tp_event = response.process_tracepoint
                    
                    # [수정 1] 변수를 미리 비워둡니다 (UnboundLocalError 방지)
                    syscall_number = None 

                    # 케이스 A: 기존 방식 (개별 tracepoint)
                    if tp_event.subsys == "syscalls":
                        syscall_number = SYSCALL_MAP.get(tp_event.event)
                        
                    # 케이스 B: 새로운 방식 (raw_syscalls 통째로 잡기)
                    elif tp_event.subsys == "raw_syscalls" and tp_event.event == "sys_enter":
                        try:
                            # raw_syscalls 이벤트의 첫 번째 인자(args[0])가 실제 시스템 콜 번호입니다.
                            extracted_id = tp_event.args[0].long_arg
                            # 추출된 번호가 우리가 추적하길 원하는 11개 번호(0, 1, 7 등) 안에 있으면 변수에 담습니다.
                            if extracted_id in SYSCALL_MAP.values():
                                syscall_number = extracted_id
                        except Exception:
                            pass # 인자 파싱 에러 시 무시하고 넘어감

                    # 유효한(우리가 원하는 11개 중 하나인) 시스템 콜 번호가 추출된 경우에만 실행
                    if syscall_number is not None:
                            
                        # [수정 2] 오타(kp_event -> tp_event) 수정 
                        # (그리고 터미널 버퍼링을 뚫기 위해 print가 아닌 logging을 끝까지 사용합니다.)
                        pod_name = tp_event.process.pod.name if tp_event.process.pod else "Unknown-Pod"
                        exec_id = tp_event.process.exec_id
                        
                        # 해당 프로세스의 버퍼가 없으면 새로 생성
                        if exec_id not in process_buffers:
                            process_buffers[exec_id] = []
                        
                        current_buffer = process_buffers[exec_id]
                        current_buffer.append(syscall_number)
        
                        # 5-gram 배열 완성 시 ML 추론 (Non-overlapping)
                        if len(current_buffer) == 5:
                            # 모델 입력을 위해 2D 배열로 변환
                            input_data = np.array(current_buffer).reshape(1, -1)
                            prediction = model.predict(input_data)[0]

                            total_eval_count += 1
            
                            # 악성(크립토재킹) 탐지 시 (학습 라벨 기준에 맞춰 0 또는 1 확인 필요)
                            if prediction == 0: 
                                total_mal_count += 1
                                logging.warning(f"🚨 [탐지] 파드: {pod_name} | 패턴: {current_buffer} | 프로세스: {exec_id}")
                            else:
                                total_normal_count += 1
                                logging.info(f"✅ [정상] 파드: {pod_name} | 패턴: {current_buffer} | 프로세스: {exec_id}")
                            
                            # ★ 핵심: 추론이 끝난 해당 프로세스의 버퍼만 깔끔하게 비움 (다음 5-gram 수집 시작)
                            current_buffer.clear()

                            # 1000개 단위로 중간 리포트 출력
                            if total_eval_count % 1000 == 0:
                                logging.info("\n" + "="*60)
                                logging.info(f"📊 [중간 평가 리포트] 현재까지 분석한 총 5-gram 패턴: {total_eval_count}개")
                                logging.info(f"   ▶ 정상(Normal) 누적: {total_normal_count}개")
                                logging.info(f"   ▶ 악성(Malware) 누적: {total_mal_count}개")
                                
                                # 총 판단 (전체 중 악성 비율로 판단)
                                mal_ratio = (total_mal_count / total_eval_count) * 100
                                
                                if mal_ratio > 10.0:
                                    logging.warning(f"⚠️ [시스템 상태: 심각] 악성 패턴 비율이 {mal_ratio:.1f}% 입니다. 크립토재킹 공격이 확실시됩니다!")
                                elif mal_ratio > 0.0:
                                    logging.warning(f"⚠️ [시스템 상태: 경고] 악성 패턴이 일부 감지되었습니다. 추적 관찰이 필요합니다.")
                                else:
                                    logging.info("✅ [시스템 상태: 안전] 감지된 악성 패턴이 없습니다. 클린 상태입니다.")
                                    
                                logging.info("="*60)
                                logging.info("사용자 확인을 위해 10초간 로그 출력을 일시 정지합니다...\n")
                                
                                time.sleep(10)
                                logging.info("▶ 다시 실시간 분석을 재개합니다!\n")

        except grpc.RpcError as e:
            logging.error(f"gRPC 세션 강제 단절 발생 (상세: {e.details()})")
            logging.info(f"시스템 안정성을 위해 {backoff}초 동안 실행 유예 후 재연결 루프를 수행합니다...")
            time.sleep(backoff)
            backoff = min(backoff * 2, max_backoff)
            process_buffers.clear()

if __name__ == '__main__':
    logging.info("========================================================")
    logging.info("Project Janus - eBPF 기반 ML 탐지 엔진 구동")
    logging.info("========================================================")
    
    model_path = 'cryptojacking_dt_model_v2.joblib' 
    
    try:
        logging.info(f"추론 엔진(Decision Tree) 로드 중: {model_path}")
        dt_model = joblib.load(model_path)
        logging.info("모델 적재 완료. 실시간 스트리밍 대기 모드로 진입합니다.")
        
        connect_and_stream(dt_model)
    
    except KeyboardInterrupt:
        print("\n")
        logging.warning("🛑 [시스템 종료] 사용자에 의해 강제 종료되었습니다 (Ctrl+C).")
        os._exit(0)
        
    except Exception as e:
        logging.error(f"모델 로드 실패. 파일 경로와 환경을 다시 확인하십시오: {e}")