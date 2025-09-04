#include <format>

#include "config.h"
#include "logger.h"

Config::Config(const std::string& filename) {
    parse_config(filename);
}

// 설정값 config.yml 파일에서 로드
void Config::parse_config(const std::string& filename) {
    try {
        YAML::Node config = YAML::LoadFile(filename);

        // 네트워크 설정
        if (config["network"]) {
            net_config_.capture_interface = config["network"]["capture_interface"].as<std::string>();
            if (config["network"]["bind_interface"]) {
                net_config_.bind_interface = config["network"]["bind_interface"].as<std::string>();
            }
        }

        // db 설정
        if (config["database"]) {
            const auto& db_node = config["database"];
            std::string host = db_node["host"].as<std::string>();
            std::string port = db_node["port"].as<std::string>();
            std::string dbname = db_node["dbname"].as<std::string>();
            std::string user = db_node["user"].as<std::string>();
            std::string password = db_node["password"].as<std::string>();
            
            // 타임아웃 설정 로드
            if (db_node["connect_timeout"]) {
                db_config_.connect_timeout = db_node["connect_timeout"].as<int>();
            }
            if (db_node["statement_timeout"]) {
                db_config_.statement_timeout = db_node["statement_timeout"].as<int>();
            }
            
            // 연결 문자열에 connect_timeout만 포함 (statement_timeout은 연결 후 SQL로 설정)
            db_config_.conn_str = std::format("host={} port={} dbname={} user={} password={} connect_timeout={}",
                                  host, port, dbname, user, password, db_config_.connect_timeout);
            db_config_.sync_interval_seconds = db_node["sync_interval_seconds"].as<int>();
            db_config_.grade_sync_interval_seconds = db_node["grade_sync_interval_seconds"].as<int>();
            
            // 커넥션 풀 설정
            if (db_node["connection_pool_default_size"]) {
                db_config_.connection_pool_default_size = db_node["connection_pool_default_size"].as<size_t>();
            }
            if (db_node["connection_pool_max_size"]) {
                db_config_.connection_pool_max_size = db_node["connection_pool_max_size"].as<size_t>();
            }
        }

        // Sinkhole 설정
        if (config["sinkhole"]) {
            sinkhole_config_.ip_address = config["sinkhole"]["sinkhole_ip"].as<std::string>();
        }

        // Packet log 설정
        if (config["packet_log"]) {
            const auto& pl_node = config["packet_log"];
            if (pl_node["pool_size"]) packet_log_config_.pool_size = pl_node["pool_size"].as<size_t>();
            if (pl_node["buffer_size"]) packet_log_config_.buffer_size = pl_node["buffer_size"].as<size_t>();
            if (pl_node["flush_interval_ms"]) packet_log_config_.flush_interval = std::chrono::milliseconds(pl_node["flush_interval_ms"].as<int>());
            if (pl_node["flush_threshold"]) packet_log_config_.flush_threshold = pl_node["flush_threshold"].as<size_t>();
            if (pl_node["max_retries"]) packet_log_config_.max_retries = pl_node["max_retries"].as<int>();
            if (pl_node["retry_delay_ms"]) packet_log_config_.retry_delay = std::chrono::milliseconds(pl_node["retry_delay_ms"].as<int>());
        }

        if (config["memory_pool"]) {
            const auto& mp_node = config["memory_pool"];
            if (mp_node["dns_pool_size"]) dns_memory_pool_size_ = mp_node["dns_pool_size"].as<size_t>();
            if (mp_node["http_pool_size"]) http_memory_pool_size_ = mp_node["http_pool_size"].as<size_t>();
        }

        LOG_DEBUG("network: capture_interface: {}, bind_interface: {}", net_config_.capture_interface, net_config_.bind_interface);
        LOG_DEBUG("database: conn_str: {}, sync_interval_seconds: {}, grade_sync_interval_seconds: {}, pool_default: {}, pool_max: {}, connect_timeout: {}, statement_timeout: {}", 
                  db_config_.conn_str, db_config_.sync_interval_seconds, db_config_.grade_sync_interval_seconds,
                  db_config_.connection_pool_default_size, db_config_.connection_pool_max_size,
                  db_config_.connect_timeout, db_config_.statement_timeout);
        LOG_DEBUG("sinkhole: sinkhole_ip: {}", sinkhole_config_.ip_address);
        LOG_DEBUG("packet_log: pool_size: {}, buffer_size: {}, flush_interval_ms: {}, flush_threshold: {}, max_retries: {}, retry_delay_ms: {}",
                  packet_log_config_.pool_size, packet_log_config_.buffer_size, packet_log_config_.flush_interval.count(),
                  packet_log_config_.flush_threshold, packet_log_config_.max_retries, packet_log_config_.retry_delay.count());
        LOG_DEBUG("memory_pool: dns_pool_size: {}, http_pool_size: {}", dns_memory_pool_size_, http_memory_pool_size_);
    } catch (const YAML::Exception& e) {
        LOG_ERROR_AND_THROW_RUNTIME("YAML 파싱 실패 '{}' : {}", filename, e.what());
    }
}