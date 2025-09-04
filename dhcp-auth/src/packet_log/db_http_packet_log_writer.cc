#include "packet_log/db_http_packet_log_writer.h"
#include <libpq-fe.h>
#include "logger.h"
#include "db_manager.h"
#include <future>
#include <ctime>
#include <arpa/inet.h>
#include <cstring>
#include <fstream>
#include <iomanip>
#include <sstream>
#include <sys/stat.h>
#include <errno.h>

// Forward declarations
static bool send_http_binary_row(PGconn* conn, const HttpPacketLogEntry* entry);
static bool write_http_binary_row_to_file(std::ofstream& file, const HttpPacketLogEntry* entry);
static int64_t convert_timestamp_to_postgres_binary(const std::string& timestamp_str);

DbHttpPacketLogWriter::DbHttpPacketLogWriter(const std::string& conn_str, const PacketLogConfig& config, 
                                             ConnectionAcquirer acquire_conn, ConnectionReleaser release_conn)
    : config_(config), conn_str_(conn_str), acquire_conn_(acquire_conn), release_conn_(release_conn) {
    LOG_DEBUG("DbHttpPacketLogWriter 초기화: pool_size={}, buffer_size={}", config_.pool_size, config_.buffer_size);
    pool_ = std::make_unique<HttpPacketLogPool>(config_.pool_size);
}

DbHttpPacketLogWriter::~DbHttpPacketLogWriter() {
    stop();
    flush_http_packet_logs();

    // 마지막 DB 삽입 작업 완료 대기
    if (last_insert_future_.valid()) {
        last_insert_future_.wait();
    }
}

void DbHttpPacketLogWriter::start() {
    running_ = true;
    inserter_thread_ = std::thread([this]() {
        while (running_.load()) {
            std::this_thread::sleep_for(config_.flush_interval);
            if (!running_.load()) break;
            flush_http_packet_logs();
        }
    });
}

void DbHttpPacketLogWriter::stop() {
    if (running_.exchange(false)) {
        if (inserter_thread_.joinable()) inserter_thread_.join();
    }
}

void DbHttpPacketLogWriter::add_http_packet_log(HttpPacketLogEntry* entry) {
    if (!entry) {
        LOG_ERROR("add_http_packet_log: entry가 null입니다");
        return;
    }
    buffer_.enqueue(entry);
}

void DbHttpPacketLogWriter::flush_http_packet_logs() {
    std::vector<HttpPacketLogEntryGuard> batch_guards;
    HttpPacketLogEntry* entry = nullptr;
    while (buffer_.try_dequeue(entry)) {
        batch_guards.emplace_back(pool_.get(), entry);
        if (batch_guards.size() >= config_.flush_threshold) break;
    }
    if (!batch_guards.empty()) {
        // 이전 작업이 완료되지 않았다면 완료될 때까지 대기
        if (last_insert_future_.valid()) {
            auto status = last_insert_future_.wait_for(std::chrono::milliseconds(100));
            if (status != std::future_status::ready) {
                LOG_WARN("이전 HTTP DB 삽입 작업이 아직 진행 중입니다. 완료 대기 중...");
                last_insert_future_.wait();  // 블로킹 대기로 메모리 안전성 보장
                LOG_DEBUG("이전 HTTP DB 삽입 작업 완료됨");
            }
            // 이전 작업에서 예외가 발생했는지 확인 (예외를 다시 던지지 않고 로그만 기록)
            try {
                last_insert_future_.get();
            } catch (const std::exception& e) {
                LOG_ERROR("이전 비동기 HTTP DB 삽입 작업에서 예외 발생했지만 계속 진행: {}", e.what());
            } catch (...) {
                LOG_ERROR("이전 비동기 HTTP DB 삽입 작업에서 알 수 없는 예외 발생했지만 계속 진행");
            }
        }
        last_insert_future_ = std::async(std::launch::async, [this, guards = std::move(batch_guards)]() mutable {
            try {
                bulk_insert_http_packet_logs(guards);
                // HttpPacketLogEntryGuard 소멸자가 자동으로 pool_->release() 호출
            } catch (const std::exception& e) {
                LOG_ERROR("비동기 bulk_insert_http_packet_logs 예외 발생: {}", e.what());
            } catch (...) {
                LOG_ERROR("비동기 bulk_insert_http_packet_logs 알 수 없는 예외 발생");
            }
        });
    }
}

void DbHttpPacketLogWriter::bulk_insert_http_packet_logs(const std::vector<HttpPacketLogEntryGuard>& entries) {
    if (entries.empty()) return;
    
    LOG_DEBUG("bulk_insert_http_packet_logs 시작: {}개 엔트리 처리", entries.size());
    
    int retry_count = 0;
    while (retry_count < config_.max_retries) {
        PGconn* conn = nullptr;
        
        // 커넥션 풀이 있으면 사용, 없으면 직접 연결
        if (acquire_conn_) {
            conn = acquire_conn_();
        } else {
            conn = PQconnectdb(conn_str_.c_str());
        }
        
        if (!conn || PQstatus(conn) != CONNECTION_OK) {
            LOG_ERROR("bulk_insert_http_packet_logs: DB 연결 실패 (시도 {}/{}): {}", retry_count + 1, config_.max_retries, 
                     conn ? PQerrorMessage(conn) : "커넥션 풀에서 연결 획득 실패");
            
            cleanup_connection(conn);
            
            retry_count++;
            if (retry_count < config_.max_retries) {
                std::this_thread::sleep_for(config_.retry_delay * retry_count);
                continue;
            } else {
                LOG_ERROR("bulk_insert_http_packet_logs: 최대 재시도 횟수 초과. 파일로 백업 시도: {}개", entries.size());
                if (!save_to_binary_file(entries)) {
                    LOG_ERROR("HTTP 백업 파일 저장도 실패. {}개 로그 폐기", entries.size());
                }
                return;
            }
        }
        
        // statement_timeout 설정 (연결 후)
        PGresult* timeout_res = PQexec(conn, "SET statement_timeout = 10000");
        if (PQresultStatus(timeout_res) != PGRES_COMMAND_OK) {
            LOG_ERROR("statement_timeout 설정 실패: {}", PQresultErrorMessage(timeout_res));
        }
        PQclear(timeout_res);
        
        // 트랜잭션 시작
        PGresult* res = PQexec(conn, "BEGIN");
        if (PQresultStatus(res) != PGRES_COMMAND_OK) {
            LOG_ERROR("bulk_insert_http_packet_logs: 트랜잭션 시작 실패 (시도 {}/{}): {}", retry_count + 1, config_.max_retries, PQresultErrorMessage(res));
            PQclear(res);
            cleanup_connection(conn);
            retry_count++;
            if (retry_count < config_.max_retries) {
                std::this_thread::sleep_for(config_.retry_delay * retry_count);
                continue;
            } else {
                return;
            }
        }
        PQclear(res);
        
        // COPY 명령어 시작 - HTTP 테이블 구조에 맞게 수정
        res = PQexec(conn, "COPY tb_http_packet_log (timestamp, src_addr, src_port, dst_addr, dst_port, is_tls, engine_mode, is_rejected, host, url) FROM STDIN WITH (FORMAT BINARY)");
        if (PQresultStatus(res) != PGRES_COPY_IN) {
            LOG_ERROR("bulk_insert_http_packet_logs: COPY 명령 실패 (시도 {}/{}): {}", retry_count + 1, config_.max_retries, PQresultErrorMessage(res));
            PQclear(res);
            PQexec(conn, "ROLLBACK");
            cleanup_connection(conn);
            retry_count++;
            if (retry_count < config_.max_retries) {
                std::this_thread::sleep_for(config_.retry_delay * retry_count);
                continue;
            } else {
                return;
            }
        }
        PQclear(res);
        
        // BINARY 파일 헤더 전송 (19바이트)
        char header[19];
        memcpy(header, "PGCOPY\n\xff\r\n\0", 11); // 시그니처
        uint32_t flags = htonl(0);                 // Flags field (4바이트)
        uint32_t header_ext = htonl(0);           // Header extension length (4바이트)
        memcpy(header + 11, &flags, 4);
        memcpy(header + 15, &header_ext, 4);
        if (PQputCopyData(conn, header, 19) != 1) {
            LOG_ERROR("bulk_insert_http_packet_logs: BINARY 헤더 전송 실패: {}", PQerrorMessage(conn));
            PQexec(conn, "ROLLBACK");
            cleanup_connection(conn);
            retry_count++;
            continue;
        }

        // HTTP 패킷 로그 데이터 전송
        bool send_success = true;
        for (const auto& guard : entries) {
            const HttpPacketLogEntry* entry = guard.get();
            if (entry && !send_http_binary_row(conn, entry)) {
                send_success = false;
                break;
            }
        }
        
        if (send_success) {
            // 파일 트레일러 전송 (2바이트)
            uint16_t trailer = htons(0xFFFF);
            if (PQputCopyData(conn, (char*)&trailer, 2) != 1) {
                LOG_ERROR("bulk_insert_http_packet_logs: BINARY 트레일러 전송 실패: {}", PQerrorMessage(conn));
                send_success = false;
            }
        }

        if (send_success && PQputCopyEnd(conn, nullptr) == 1) {
            res = PQgetResult(conn);
            if (PQresultStatus(res) == PGRES_COMMAND_OK) {
                PQclear(res);
                res = PQexec(conn, "COMMIT");
                if (PQresultStatus(res) == PGRES_COMMAND_OK) {
                    LOG_DEBUG("{}개의 HTTP 패킷 로그를 COPY BINARY로 벌크 인서트했습니다", entries.size());
                    PQclear(res);
                    cleanup_connection(conn);
                    return; // 성공
                }
            }
            PQclear(res);
        }
        
        // 실패 시 롤백
        PQexec(conn, "ROLLBACK");
        cleanup_connection(conn);
        
        retry_count++;
        if (retry_count < config_.max_retries) {
            std::this_thread::sleep_for(config_.retry_delay * retry_count);
        }
    }
    
    LOG_ERROR("bulk_insert_http_packet_logs: 모든 재시도 실패");
}

void DbHttpPacketLogWriter::cleanup_connection(PGconn* conn) {
    if (conn) {
        if (release_conn_) {
            release_conn_(conn);
        } else {
            PQfinish(conn);
        }
    }
}

bool DbHttpPacketLogWriter::save_to_binary_file(const std::vector<HttpPacketLogEntryGuard>& entries) {
    if (entries.empty()) return true;
    
    // backup 디렉토리 생성 (없으면)
    const char* backup_dir = "/home/human/udss-engine/backup";
    if (mkdir(backup_dir, 0755) != 0 && errno != EEXIST) {
        LOG_ERROR("HTTP 백업 디렉토리 생성 실패: {}", backup_dir);
        return false;
    }
    
    std::string filename = get_backup_filename();
    std::ofstream file(filename, std::ios::binary);
    
    if (!file.is_open()) {
        LOG_ERROR("HTTP 백업 파일 생성 실패: {}", filename);
        return false;
    }
    
    try {
        // BINARY 파일 헤더 전송 (19바이트)
        char header[19];
        memcpy(header, "PGCOPY\n\xff\r\n\0", 11); // 시그니처
        uint32_t flags = htonl(0);                 // Flags field (4바이트)
        uint32_t header_ext = htonl(0);           // Header extension length (4바이트)
        memcpy(header + 11, &flags, 4);
        memcpy(header + 15, &header_ext, 4);
        file.write(header, 19);
        if (file.fail()) {
            LOG_ERROR("HTTP 백업 파일 헤더 쓰기 실패: {}", filename);
            return false;
        }
        
        // 각 row 데이터 전송
        for (const auto& guard : entries) {
            if (!write_http_binary_row_to_file(file, guard.get())) {
                LOG_ERROR("HTTP 백업 파일 로우 쓰기 실패: {}", filename);
                return false;  // file은 catch 블록에서 정리됨
            }
        }
        
        // 파일 종료 시그니처 (-1, 2바이트)
        uint16_t file_trailer = htons(0xFFFF);
        file.write((char*)&file_trailer, 2);
        
        if (file.fail()) {
            LOG_ERROR("HTTP 백업 파일 트레일러 쓰기 실패: {}", filename);
            return false;
        }
        
        LOG_INFO("HTTP 패킷 로그 백업 파일 저장 완료: {} ({}개 항목)", filename, entries.size());
        return true;
        
    } catch (const std::exception& e) {
        LOG_ERROR("HTTP 백업 파일 저장 중 예외 발생: {} - {}", filename, e.what());
        return false;
    }
}

std::string DbHttpPacketLogWriter::get_backup_filename() {
    auto now = std::chrono::system_clock::now();
    std::time_t now_c = std::chrono::system_clock::to_time_t(now);
    
    std::stringstream ss;
    ss << "/home/human/udss-engine/backup/failed_http_packets_" << std::put_time(std::gmtime(&now_c), "%Y%m%d_%H%M%S") << ".bin";
    return ss.str();
}

HttpPacketLogEntry* DbHttpPacketLogWriter::acquire_entry() {
    if (pool_) {
        return pool_->acquire();
    }
    return nullptr;
}

void DbHttpPacketLogWriter::release_entry(HttpPacketLogEntry* entry) {
    if (pool_ && entry) {
        pool_->release(entry);
    }
}

// Helper functions
static bool send_http_binary_row(PGconn* conn, const HttpPacketLogEntry* entry) {
    // ROW: 필드 개수 (2바이트, 네트워크 바이트 순서) - HTTP 테이블은 10개 필드
    uint16_t field_count = htons(10);
    if (PQputCopyData(conn, (char*)&field_count, 2) != 1) return false;
    
    // 1. timestamp (timestamptz)
    int64_t pg_timestamp = convert_timestamp_to_postgres_binary(entry->timestamp);
    int64_t timestamp_be = htobe64(pg_timestamp);
    uint32_t len = htonl(8);
    if (PQputCopyData(conn, (char*)&len, 4) != 1) return false;
    if (PQputCopyData(conn, (char*)&timestamp_be, 8) != 1) return false;
    
    // 2. src_addr (text)
    len = htonl(entry->src_addr.length());
    if (PQputCopyData(conn, (char*)&len, 4) != 1) return false;
    if (PQputCopyData(conn, entry->src_addr.c_str(), entry->src_addr.length()) != 1) return false;
    
    // 3. src_port (int4)
    len = htonl(4);
    uint32_t port = htonl(entry->src_port);
    if (PQputCopyData(conn, (char*)&len, 4) != 1) return false;
    if (PQputCopyData(conn, (char*)&port, 4) != 1) return false;
    
    // 4. dst_addr (text)
    len = htonl(entry->dst_addr.length());
    if (PQputCopyData(conn, (char*)&len, 4) != 1) return false;
    if (PQputCopyData(conn, entry->dst_addr.c_str(), entry->dst_addr.length()) != 1) return false;
    
    // 5. dst_port (int4)
    len = htonl(4);
    port = htonl(entry->dst_port);
    if (PQputCopyData(conn, (char*)&len, 4) != 1) return false;
    if (PQputCopyData(conn, (char*)&port, 4) != 1) return false;
    
    // 6. is_tls (int4)
    len = htonl(4);
    uint32_t tls = htonl(entry->is_tls);
    if (PQputCopyData(conn, (char*)&len, 4) != 1) return false;
    if (PQputCopyData(conn, (char*)&tls, 4) != 1) return false;
    
    // 7. engine_mode (int4)
    len = htonl(4);
    uint32_t mode = htonl(entry->engine_mode);
    if (PQputCopyData(conn, (char*)&len, 4) != 1) return false;
    if (PQputCopyData(conn, (char*)&mode, 4) != 1) return false;
    
    // 8. is_rejected (int4)
    len = htonl(4);
    uint32_t rejected = htonl(entry->is_rejected);
    if (PQputCopyData(conn, (char*)&len, 4) != 1) return false;
    if (PQputCopyData(conn, (char*)&rejected, 4) != 1) return false;
    
    // 9. host (text)
    len = htonl(entry->host.length());
    if (PQputCopyData(conn, (char*)&len, 4) != 1) return false;
    if (PQputCopyData(conn, entry->host.c_str(), entry->host.length()) != 1) return false;
    
    // 10. url (text)
    len = htonl(entry->url.length());
    if (PQputCopyData(conn, (char*)&len, 4) != 1) return false;
    if (PQputCopyData(conn, entry->url.c_str(), entry->url.length()) != 1) return false;
    
    return true;
}

static bool write_http_binary_row_to_file(std::ofstream& file, const HttpPacketLogEntry* entry) {
    try {
        // ROW: 필드 개수 (2바이트, 네트워크 바이트 순서) - HTTP는 10개 필드
        uint16_t field_count = htons(10);
        file.write((char*)&field_count, 2);
        
        // 1. timestamp (timestamptz) - PostgreSQL은 int64 마이크로초 (2000-01-01 00:00:00 UTC 기준)
        uint32_t len = htonl(8);
        file.write((char*)&len, 4);
        int64_t pg_timestamp = convert_timestamp_to_postgres_binary(entry->timestamp);
        int64_t timestamp_be = htobe64(pg_timestamp);
        file.write((char*)&timestamp_be, 8);
        
        // 2. src_addr (text)
        len = htonl(entry->src_addr.length());
        file.write((char*)&len, 4);
        file.write(entry->src_addr.c_str(), entry->src_addr.length());
        
        // 3. src_port (int4)
        len = htonl(4);
        uint32_t port = htonl(entry->src_port);
        file.write((char*)&len, 4);
        file.write((char*)&port, 4);
        
        // 4. dst_addr (text)
        len = htonl(entry->dst_addr.length());
        file.write((char*)&len, 4);
        file.write(entry->dst_addr.c_str(), entry->dst_addr.length());
        
        // 5. dst_port (int4)
        len = htonl(4);
        port = htonl(entry->dst_port);
        file.write((char*)&len, 4);
        file.write((char*)&port, 4);
        
        // 6. is_tls (int4)
        len = htonl(4);
        uint32_t tls = htonl(entry->is_tls);
        file.write((char*)&len, 4);
        file.write((char*)&tls, 4);
        
        // 7. engine_mode (int4)
        len = htonl(4);
        uint32_t mode = htonl(entry->engine_mode);
        file.write((char*)&len, 4);
        file.write((char*)&mode, 4);
        
        // 8. is_rejected (int4)
        len = htonl(4);
        uint32_t rejected = htonl(entry->is_rejected);
        file.write((char*)&len, 4);
        file.write((char*)&rejected, 4);
        
        // 9. host (text)
        len = htonl(entry->host.length());
        file.write((char*)&len, 4);
        file.write(entry->host.c_str(), entry->host.length());
        
        // 10. url (text)
        len = htonl(entry->url.length());
        file.write((char*)&len, 4);
        file.write(entry->url.c_str(), entry->url.length());
        
        // 모든 쓰기 작업 완료 후 상태 확인
        return !file.fail();
    } catch (const std::exception& e) {
        LOG_ERROR("write_http_binary_row_to_file 예외: {}", e.what());
        return false;
    }
}

static int64_t convert_timestamp_to_postgres_binary(const std::string& timestamp_str) {
    // timestamp 형식: "2025-07-24 16:12:22+09"
    if (timestamp_str.empty() || timestamp_str.length() < 19) {
        LOG_ERROR("timestamp 문자열이 너무 짧음: {}", timestamp_str);
        return 0;
    }
    
    struct tm tm_time = {};
    int timezone_offset = 9; // 기본값 +09
    
    // timestamp 파싱 - 더 엄격한 검증
    int parsed = sscanf(timestamp_str.c_str(), "%d-%d-%d %d:%d:%d+%d", 
                       &tm_time.tm_year, &tm_time.tm_mon, &tm_time.tm_mday,
                       &tm_time.tm_hour, &tm_time.tm_min, &tm_time.tm_sec,
                       &timezone_offset);
    
    if (parsed < 6) {
        LOG_ERROR("timestamp 파싱 실패 (파싱된 필드: {}): {}", parsed, timestamp_str);
        return 0;
    }
    
    // 날짜/시간 범위 검증
    if (tm_time.tm_year < 1900 || tm_time.tm_year > 3000 ||
        tm_time.tm_mon < 1 || tm_time.tm_mon > 12 ||
        tm_time.tm_mday < 1 || tm_time.tm_mday > 31 ||
        tm_time.tm_hour < 0 || tm_time.tm_hour > 23 ||
        tm_time.tm_min < 0 || tm_time.tm_min > 59 ||
        tm_time.tm_sec < 0 || tm_time.tm_sec > 60 ||  // 윤초 고려
        timezone_offset < -12 || timezone_offset > 14) {
        LOG_ERROR("timestamp 값이 유효하지 않음: {} (year={}, mon={}, day={}, hour={}, min={}, sec={}, tz={})", 
                  timestamp_str, tm_time.tm_year, tm_time.tm_mon, tm_time.tm_mday,
                  tm_time.tm_hour, tm_time.tm_min, tm_time.tm_sec, timezone_offset);
        return 0;
    }
    
    tm_time.tm_year -= 1900; // year since 1900
    tm_time.tm_mon -= 1;     // month 0-11
    tm_time.tm_isdst = 0;    // no DST
    
    // mktime은 로컬 시간으로 해석하므로 UTC로 직접 변환
    time_t local_time = mktime(&tm_time);
    if (local_time == -1) {
        LOG_ERROR("mktime 실패: {}", timestamp_str);
        return 0;
    }
    
    // 로컬 시간과 UTC 시간의 차이 계산
    time_t gmt_time = timegm(&tm_time);
    
    // 시간대 오프셋 적용
    time_t utc_time = gmt_time - (timezone_offset * 3600);

    // PostgreSQL epoch (2000-01-01 00:00:00 UTC)로부터의 마이크로초 계산
    const time_t pg_epoch = 946684800; // 2000-01-01 00:00:00 UTC (unix timestamp)
    int64_t pg_timestamp = (int64_t)(utc_time - pg_epoch) * 1000000LL; // 마이크로초 단위
    
    return pg_timestamp;
}