#ifndef DB_MANAGER_H
#define DB_MANAGER_H

#include <string>
#include <unordered_set>
#include <shared_mutex> 
#include <thread>       
#include <atomic>      
#include <condition_variable> 
#include <mutex>       
#include <vector>
#include <chrono>
#include <libpq-fe.h>
#include <queue>

#include "config.h"
#include "domain_matcher.h"
#include "packet_log/ipacket_log_writer.h"
#include "packet_log/ihttp_packet_log_writer.h"
#include "packet_log/packet_log_entry.h"

// Forward declaration
struct PacketLogConfig;
struct DbConfig;

// === [추가] RAII 스레드 래퍼 ===
class ScopedThread {
    std::thread thread_;
public:
    template<typename... Args>
    ScopedThread(Args&&... args) : thread_(std::forward<Args>(args)...) {}
    
    ~ScopedThread() { 
        if (thread_.joinable()) {
            thread_.join(); 
        }
    }
    
    // 이동 생성자
    ScopedThread(ScopedThread&& other) noexcept : thread_(std::move(other.thread_)) {}
    
    // 이동 대입 연산자
    ScopedThread& operator=(ScopedThread&& other) noexcept {
        if (this != &other) {
            if (thread_.joinable()) {
                thread_.join();
            }
            thread_ = std::move(other.thread_);
        }
        return *this;
    }
    
    // 복사 방지
    ScopedThread(const ScopedThread&) = delete;
    ScopedThread& operator=(const ScopedThread&) = delete;
    
    // 스레드 상태 확인
    bool joinable() const { return thread_.joinable(); }
    void join() { thread_.join(); }
    void detach() { thread_.detach(); }
};


// === timestamp 생성 헬퍼 함수 선언 ===
std::string get_current_timestamp();

// BPF 스켈레톤 구조체 전방 선언
struct xdp_filter_bpf;

// db 동기화 관련 인스턴스 - 싱글톤
class DbManager {
public:
    // self 반환
    static DbManager& get_instance();

    // 동기화 스레드
    void start_sync(const std::string& conn_str, int sync_interval, struct xdp_filter_bpf* skel);

    // 초기 동기화 완료까지 대기
    void wait_for_initial_sync();

    // 종료
    void stop_sync();

    // 화이트리스트에 존재하는지 확인
    bool is_ip_whitelisted(const std::string& ip) const;

    // 엔진모드
    int get_engine_mode() const;

    // === 패킷 로그 관련 함수들 ===
    void add_packet_log(PacketLogEntry* entry);
    void flush_packet_logs();
    
    // === HTTP 패킷 로그 관련 함수들 ===
    void add_http_packet_log(HttpPacketLogEntry* entry);
    void flush_http_packet_logs();
    
    // PacketLogPool 인터페이스
    PacketLogEntry* acquire_packet_log_entry();
    void release_packet_log_entry(PacketLogEntry* entry);
    
    // HttpPacketLogPool 인터페이스
    HttpPacketLogEntry* acquire_http_packet_log_entry();
    void release_http_packet_log_entry(HttpPacketLogEntry* entry);
    
    // 커넥션 풀 접근 메서드
    PGconn* acquire_db_connection();
    void release_db_connection(PGconn* conn);

    DbManager(const PacketLogConfig& config, const DbConfig& db_config);
    ~DbManager();

private:
    // db 동기화
    void sync_loop();
    
    // 복사, 대입 연산자 삭제
    DbManager(const DbManager&) = delete;
    DbManager& operator=(const DbManager&) = delete;

    // --- 멤버 변수 ---
    
    // ip_whitelist_에 대한 스레드 안전 접근을 위한 뮤텍스.
    mutable std::shared_mutex mutex_;
    std::unordered_set<std::string> ip_auth_list_;

    // BPF 맵 및 프로그램에 접근하기 위한 스켈레톤 객체 포인터.
    struct xdp_filter_bpf* skel_ = nullptr;

    // 이중 버퍼링을 위한 두 BPF 화이트리스트 맵의 파일 디스크립터(FD) 배열.
    int inner_map_fds_[2] = {-1, -1};

    // 현재 활성 BPF 맵의 인덱스 (0 또는 1). 원자적으로 접근됩니다.
    std::atomic<int> active_map_index_{0};

    // 현재 엔진 동작 모드 (0: 모니터링, 1: 차단). 원자적으로 접근됩니다.
    std::atomic<int> engine_mode_{0};

    // 백그라운드 동기화 작업을 수행하는 스레드 객체.
    ScopedThread sync_thread_;
    
    // Grade 동기화를 위한 별도 스레드
    ScopedThread grade_sync_thread_;

    // 동기화 스레드의 실행 상태를 제어하는 플래그.
    std::atomic<bool> running_ = false;
    std::atomic<bool> grade_sync_running_ = false;

    // 데이터베이스 연결 정보.
    std::string conn_str_;

    // 데이터베이스 동기화 주기 (초).
    int sync_interval_ = 60;
    
    // 스레드를 안전하게 종료하고 깨우기 위한 조건 변수와 뮤텍스.
    std::mutex cv_mutex_;
    std::condition_variable cv_;
    
    // 초기 동기화 완료 관련
    std::atomic<bool> initial_sync_completed_{false};
    std::atomic<bool> initial_grade_sync_completed_{false};
    std::mutex initial_sync_mutex_;
    std::condition_variable initial_sync_cv_;

    std::unique_ptr<IPacketLogWriter> packet_log_writer_;
    std::unique_ptr<IHttpPacketLogWriter> http_packet_log_writer_;
    
    // 커넥션 풀 관련
    std::queue<PGconn*> connection_pool_;
    mutable std::mutex pool_mutex_;
    std::condition_variable pool_condition_;
    size_t pool_size_;
    size_t max_connections_;
    std::atomic<size_t> active_connections_{0};
    
    // 커넥션 풀 메서드
    PGconn* acquire_connection();
    void release_connection(PGconn* conn);
    bool is_connection_valid(PGconn* conn);
    PGconn* create_new_connection();
};

#endif // DB_MANAGER_H
