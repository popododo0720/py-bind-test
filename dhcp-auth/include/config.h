#pragma once

#include <string>
#include <chrono>
#include <yaml-cpp/yaml.h>

// CMakeLists.txt에서 주입
// CMake 없이 컴파일할 경우 대비해 기본값 설정
#ifndef PROJECT_SOURCE_DIR
#define PROJECT_SOURCE_DIR "."
#endif

// db 설정
struct DbConfig {
    std::string host;
    std::string port;
    std::string dbname;
    std::string user;
    std::string password;
    std::string conn_str;
    int sync_interval_seconds;
    int grade_sync_interval_seconds;
    size_t connection_pool_default_size = 3;
    size_t connection_pool_max_size = 5;
    int connect_timeout = 5;           // DB 연결 타임아웃 (초)
    int statement_timeout = 10000;     // SQL 실행 타임아웃 (밀리초)
};

// 네트워크 설정
struct NetConfig {
    std::string capture_interface;
    std::string bind_interface;
};

// 싱크홀 설정
struct SinkholeConfig {
    std::string ip_address;
};

// 패킷 로그 설정
struct PacketLogConfig {
    size_t pool_size = 2000;
    size_t buffer_size = 10000;
    std::chrono::milliseconds flush_interval{200};
    size_t flush_threshold = 1000;
    int max_retries = 3;
    std::chrono::milliseconds retry_delay{100};
};

// 설정 구조체
class Config {
    public:
        explicit Config(const std::string& filename);

        const NetConfig& get_net_config() const { return net_config_; }
        const DbConfig& get_db_config() const { return db_config_; }
        const SinkholeConfig& get_sinkhole_config() const { return sinkhole_config_; }
        const PacketLogConfig& get_packet_log_config() const { return packet_log_config_; }
        size_t get_dns_memory_pool_size() const { return dns_memory_pool_size_; }
        size_t get_http_memory_pool_size() const { return http_memory_pool_size_; }
    
    private:
        void parse_config(const std::string& filename);

        NetConfig net_config_;
        DbConfig db_config_;
        SinkholeConfig sinkhole_config_;
        PacketLogConfig packet_log_config_;
        size_t dns_memory_pool_size_ = 8096; // 기본값
        size_t http_memory_pool_size_ = 8096; // 기본값
};
