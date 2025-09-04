#include <bpf/bpf.h>          
#include <libpq-fe.h>       
#include <arpa/inet.h>      
#include <chrono>          
#include <mutex>    
#include <ctime>

#include "db_manager.h"
#include "logger.h"
#include "config.h"
#include "packet_log/db_http_packet_log_writer.h"
#include "xdp_filter.skel.h" 
#include "packet_log/db_packet_log_writer.h"

// 생성자
DbManager::DbManager(const PacketLogConfig& config, const DbConfig& db_config)
    : conn_str_(db_config.conn_str),
      packet_log_writer_(std::unique_ptr<IPacketLogWriter>(
          new DbPacketLogWriter(db_config.conn_str, config, 
                                [this]() { return this->acquire_db_connection(); },
                                [this](PGconn* conn) { this->release_db_connection(conn); }))),
      http_packet_log_writer_(std::unique_ptr<IHttpPacketLogWriter>(
          new DbHttpPacketLogWriter(db_config.conn_str, config, 
                                    [this]() { return this->acquire_db_connection(); },
                                    [this](PGconn* conn) { this->release_db_connection(conn); }))),
      pool_size_(db_config.connection_pool_default_size),
      max_connections_(db_config.connection_pool_max_size) {
    
    static_cast<DbPacketLogWriter*>(packet_log_writer_.get())->start();
    static_cast<DbHttpPacketLogWriter*>(http_packet_log_writer_.get())->start();

    // 커넥션 풀 초기화
    for (size_t i = 0; i < pool_size_; ++i) {
        PGconn* conn = create_new_connection();
        if (conn) {
            connection_pool_.push(conn);
        }
    }
    LOG_INFO("DB 커넥션 풀 초기화 완료: {}/{} 연결", connection_pool_.size(), pool_size_);
}

// 소멸자
DbManager::~DbManager() {
    LOG_INFO("DbManager 소멸자 시작");
    stop_sync();
    if (packet_log_writer_) {
        static_cast<DbPacketLogWriter*>(packet_log_writer_.get())->stop();
    }
    if (http_packet_log_writer_) {
        static_cast<DbHttpPacketLogWriter*>(http_packet_log_writer_.get())->stop();
    }

    // 커넥션 풀 정리
    std::lock_guard<std::mutex> lock(pool_mutex_);
    while (!connection_pool_.empty()) {
        PGconn* conn = connection_pool_.front();
        connection_pool_.pop();
        if (conn) {
            PQfinish(conn);
        }
    }
    LOG_INFO("DbManager 소멸자 완료");
}

// 동기화 스레드
void DbManager::start_sync(const std::string& conn_str, int sync_interval, struct xdp_filter_bpf* skel) {
    if (running_) {
        return; // 이미 실행 중이면 아무것도 하지 않음
    }
    conn_str_ = std::move(conn_str);
    sync_interval_ = sync_interval;
    skel_ = skel;

    // BPF 스켈레톤에서 이중 버퍼링에 사용할 두 화이트리스트 맵의 파일 디스크립터(FD)를 가져옵니다.
    inner_map_fds_[0] = bpf_map__fd(skel_->maps.whitelist_map_a);
    inner_map_fds_[1] = bpf_map__fd(skel_->maps.whitelist_map_b);

    if (inner_map_fds_[0] < 0 || inner_map_fds_[1] < 0) {
        LOG_ERROR("화이트리스트 맵 fd 지정 실패");
        return;
    }

    // '포인터 맵'인 active_map_info를 0으로 초기화하여, 시작 시 whitelist_map_a를 활성 맵으로 지정합니다.
    __u32 key = 0;
    __u32 initial_active_idx = 0;
    if (bpf_map_update_elem(bpf_map__fd(skel_->maps.active_map_info), &key, &initial_active_idx, BPF_ANY) != 0) {
        LOG_ERROR("초기 포인터맵 지정 실패: {}", strerror(errno));
        return;
    }

    // 사용자 공간의 활성 맵 인덱스도 초기화합니다.
    active_map_index_.store(initial_active_idx);

    // 동기화 스레드를 시작합니다.
    running_ = true;
    grade_sync_running_ = true;
    sync_thread_ = ScopedThread(&DbManager::sync_loop, this);

    LOG_INFO("db 동기화스레드 시작: {}초", sync_interval_);
}

// 소멸자
void DbManager::stop_sync() {
    if (running_.exchange(false)) { // running_ 플래그를 false로 설정하고 이전 값을 확인
        cv_.notify_one(); // 대기 중인 sync_loop 스레드를 깨움
    }
    // ScopedThread가 자동으로 join하므로 수동 join 불필요
}

void DbManager::wait_for_initial_sync() {
    std::unique_lock<std::mutex> lock(initial_sync_mutex_);
    initial_sync_cv_.wait(lock, [this] { 
        return initial_sync_completed_.load(); 
    });
    LOG_INFO("Initial sync completed (regular + grade), application ready to process packets");
}

// 주어진 IP가 (메모리에 캐시된) 화이트리스트에 있는지 확인합니다. (읽기 락 사용)
bool DbManager::is_ip_whitelisted(const std::string& ip) const {
    std::shared_lock lock(mutex_);
    return ip_auth_list_.count(ip) > 0;
}

// 현재 엔진 모드를 반환합니다. (원자적 읽기)
int DbManager::get_engine_mode() const {
    return engine_mode_.load(std::memory_order_relaxed);
}

// DB 동기화루프
void DbManager::sync_loop() {
    LOG_INFO("DB sync thread started.");
    
    const char* auth_list_query = "SELECT hostvalue FROM public.tb_dhcp_auth_list ORDER BY createdat DESC LIMIT 100000;";
    const char* mode_query = "select engine_mode from tb_dhcp_auth_engine_mode order by id desc limit 1;";

    while (running_) {
        try {
            // 1. 커넥션 풀에서 연결 획득
            PGconn* conn = acquire_connection();

            if (!conn) {
                LOG_ERROR("db 연결 획득 실패: 커넥션 풀에서 연결을 가져올 수 없음");
            } else {
                // 2. 엔진 모드 조회
                PGresult* mode_res = PQexec(conn, mode_query);
                int new_mode = -1; // -1은 조회 실패를 의미
                if (PQresultStatus(mode_res) == PGRES_TUPLES_OK && PQntuples(mode_res) > 0) {
                    char* mode_val = PQgetvalue(mode_res, 0, 0);
                    try {
                        new_mode = mode_val ? std::stoi(mode_val) : 0;
                    } catch (const std::exception& e) {
                        LOG_ERROR("엔진모드 파싱 실패: {}", e.what());
                    }
                } else {
                    LOG_ERROR("엔진모드 쿼리 에러: {}", PQresultErrorMessage(mode_res));
                }
                PQclear(mode_res);

                // 3. 인증리스트 조회
                PGresult* wl_res = PQexec(conn, auth_list_query);
                std::unordered_set<std::string> new_auth_list;
                bool auth_list_ok = false;
                if (PQresultStatus(wl_res) == PGRES_TUPLES_OK) {
                    int rows = PQntuples(wl_res);
                    for (int i = 0; i < rows; i++) {
                        char* host_val = PQgetvalue(wl_res, i, 0);
                        if (host_val) new_auth_list.insert(host_val);
                    }
                    auth_list_ok = true;
                } else {
                    LOG_ERROR("인증리스트 쿼리 에러: {}", PQresultErrorMessage(wl_res));
                }
                PQclear(wl_res);

                // 4. BPF 맵 및 메모리 상태 업데이트 (모드와 인증리스트 모두 성공적으로 가져온 경우에만)
                if (new_mode != -1 && auth_list_ok) {
                    // 제로 다운타임 업데이트
                    int inactive_idx = 1 - active_map_index_.load(); // 현재 활성 맵의 반대편 맵을 비활성 맵으로 선택
                    int inactive_fd = inner_map_fds_[inactive_idx];

                    // 먼저, 비활성 맵을 깨끗하게 비웁니다.
                    __u32 prev_key = 0, curr_key = 0;
                    while (bpf_map_get_next_key(inactive_fd, &prev_key, &curr_key) == 0) {
                        bpf_map_delete_elem(inactive_fd, &curr_key);
                        prev_key = curr_key;
                    }
                    if (bpf_map_get_next_key(inactive_fd, &prev_key, &curr_key) != -1) {
                         bpf_map_delete_elem(inactive_fd, &curr_key);
                    }
                    
                    // 비활성 맵에 새로운 인증된 사용자 데이터를 채웁니다.
                    for (const auto& ip_str : new_auth_list) {
                        struct in_addr addr;
                        if (inet_pton(AF_INET, ip_str.c_str(), &addr) == 1) {
                            __u32 value = 1;
                            bpf_map_update_elem(inactive_fd, &addr.s_addr, &value, BPF_ANY);
                        }
                    }

                    // 포인터 맵의 값을 변경하여 활성 맵을 원자적으로 전환합니다.
                    __u32 key = 0;
                    __u32 new_active_idx = inactive_idx;
                    if (bpf_map_update_elem(bpf_map__fd(skel_->maps.active_map_info), &key, &new_active_idx, BPF_ANY) != 0) {
                        LOG_ERROR("Failed to switch active whitelist map: {}", strerror(errno));
                    } else {
                        active_map_index_.store(new_active_idx); // 사용자 공간의 인덱스도 업데이트
                        LOG_DEBUG("Switched active whitelist map to index {}", new_active_idx);
                    }

                    // 사용자 공간의 인메모리 캐시도 업데이트합니다. (쓰기 락 사용)
                    {
                        std::unique_lock wl_lock(mutex_);
                        ip_auth_list_ = std::move(new_auth_list);
                        engine_mode_.store(new_mode);
                    }
                    
                    
                    LOG_INFO("DB data and BPF maps updated. Mode: {}\n\tauto list size: {}\n\t", (new_mode == 1 ? "BLOCK" : "MONITOR"), ip_auth_list_.size());
                    
                    // 초기 동기화 완료 알림 (한 번만)
                    if (!initial_sync_completed_.exchange(true)) {
                        {
                            std::lock_guard<std::mutex> lock(initial_sync_mutex_);
                        }
                        initial_sync_cv_.notify_all();
                        LOG_INFO("Initial database synchronization completed");
                    }
                } else {
                    LOG_WARN("DB sync: Failed to fetch complete data from DB. Keeping existing data and BPF maps.");
                }
            } 
            if (conn) {
                release_connection(conn);
            }
        } catch (const std::exception& e) {
            LOG_ERROR("DB sync thread caught a std::exception: {}", e.what());
        } catch (...) {
            LOG_ERROR("DB sync thread caught an unknown exception.");
        }

        // 다음 동기화 주기까지 대기합니다.
        std::unique_lock<std::mutex> lock(cv_mutex_);
        if (cv_.wait_for(lock, std::chrono::seconds(sync_interval_), [this] { return !running_.load(); })) {
            // stop_sync()에 의해 깨어났거나, 대기 시간이 끝나고 running_이 false이면 루프를 종료합니다.
            break;
        }
    }
    LOG_INFO("DB sync thread stopped.");
}

// === [추가] timestamp 생성 헬퍼 함수 ===
std::string get_current_timestamp() {
    auto now = std::chrono::system_clock::now();
    std::time_t now_c = std::chrono::system_clock::to_time_t(now);
    
    char time_buf[64];
    std::strftime(time_buf, sizeof(time_buf), "%Y-%m-%d %H:%M:%S", std::localtime(&now_c));
    
    // timezone 정보 추가 (예: +09)
    std::string result = time_buf;
    result += "+09";  // 또는 시스템 timezone을 동적으로 가져오기
    
    return result;
}

void DbManager::add_packet_log(PacketLogEntry* entry) {
    if (packet_log_writer_) {
        packet_log_writer_->add_packet_log(entry);
    }
}

void DbManager::flush_packet_logs() {
    if (packet_log_writer_) {
        packet_log_writer_->flush_packet_logs();
    }
}

PacketLogEntry* DbManager::acquire_packet_log_entry() {
    if (packet_log_writer_) {
        return static_cast<DbPacketLogWriter*>(packet_log_writer_.get())->acquire_entry();
    }
    return nullptr;
}

void DbManager::release_packet_log_entry(PacketLogEntry* entry) {
    if (packet_log_writer_ && entry) {
        static_cast<DbPacketLogWriter*>(packet_log_writer_.get())->release_entry(entry);
    }
}

// HTTP 패킷 로그 관련 함수들
void DbManager::add_http_packet_log(HttpPacketLogEntry* entry) {
    if (http_packet_log_writer_) {
        http_packet_log_writer_->add_http_packet_log(entry);
    }
}

void DbManager::flush_http_packet_logs() {
    if (http_packet_log_writer_) {
        http_packet_log_writer_->flush_http_packet_logs();
    }
}

HttpPacketLogEntry* DbManager::acquire_http_packet_log_entry() {
    if (http_packet_log_writer_) {
        return static_cast<DbHttpPacketLogWriter*>(http_packet_log_writer_.get())->acquire_entry();
    }
    return nullptr;
}

void DbManager::release_http_packet_log_entry(HttpPacketLogEntry* entry) {
    if (http_packet_log_writer_ && entry) {
        static_cast<DbHttpPacketLogWriter*>(http_packet_log_writer_.get())->release_entry(entry);
    }
}

// 커넥션 풀 메서드 구현
PGconn* DbManager::create_new_connection() {
    PGconn* conn = PQconnectdb(conn_str_.c_str());
    if (PQstatus(conn) != CONNECTION_OK) {
        LOG_ERROR("새 DB 연결 생성 실패: {}", PQerrorMessage(conn));
        PQfinish(conn);
        return nullptr;
    }
    active_connections_.fetch_add(1);
    return conn;
}

bool DbManager::is_connection_valid(PGconn* conn) {
    if (!conn) return false;
    return PQstatus(conn) == CONNECTION_OK;
}

PGconn* DbManager::acquire_connection() {
    std::unique_lock<std::mutex> lock(pool_mutex_);
    
    // 사용 가능한 연결이 있으면 반환
    if (!connection_pool_.empty()) {
        PGconn* conn = connection_pool_.front();
        connection_pool_.pop();
        
        // 연결 유효성 검사
        if (is_connection_valid(conn)) {
            return conn;
        } else {
            // 무효한 연결은 삭제하고 새로 생성
            PQfinish(conn);
            active_connections_.fetch_sub(1);
        }
    }
    
    // 최대 연결 수를 초과하지 않으면 새 연결 생성
    if (active_connections_.load() < max_connections_) {
        lock.unlock();
        return create_new_connection();
    }
    
    // 연결을 기다림 (최대 5초)
    if (pool_condition_.wait_for(lock, std::chrono::seconds(5), [this] { 
        return !connection_pool_.empty(); 
    })) {
        if (!connection_pool_.empty()) {
            PGconn* conn = connection_pool_.front();
            connection_pool_.pop();
            if (is_connection_valid(conn)) {
                return conn;
            }
            PQfinish(conn);
            active_connections_.fetch_sub(1);
        }
    }
    
    LOG_ERROR("DB 연결 획득 실패: 타임아웃 또는 최대 연결 수 도달");
    return nullptr;
}

void DbManager::release_connection(PGconn* conn) {
    if (!conn) return;
    
    std::lock_guard<std::mutex> lock(pool_mutex_);
    
    if (is_connection_valid(conn) && connection_pool_.size() < pool_size_) {
        connection_pool_.push(conn);
        pool_condition_.notify_one();
    } else {
        // 연결이 무효하거나 풀이 가득 찬 경우 연결 삭제
        PQfinish(conn);
        active_connections_.fetch_sub(1);
    }
}

// 외부에서 커넥션 풀에 접근할 수 있는 public 메서드
PGconn* DbManager::acquire_db_connection() {
    return acquire_connection();
}

void DbManager::release_db_connection(PGconn* conn) {
    release_connection(conn);
}

