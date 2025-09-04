#pragma once
#include <memory>
#include <atomic>
#include <thread>
#include <chrono>
#include <string>
#include <vector>
#include <future>
#include "ihttp_packet_log_writer.h"
#include "../config.h" // PacketLogConfig
#include "../vendor/concurrentqueue/concurrentqueue.h"
#include "packet_log/http_packet_log_pool.h"
#include "packet_log/http_packet_log_entry_guard.h"
#include <functional>
#include <libpq-fe.h>

class DbHttpPacketLogWriter : public IHttpPacketLogWriter {
public:
    using ConnectionAcquirer = std::function<PGconn*()>;
    using ConnectionReleaser = std::function<void(PGconn*)>;
    
    DbHttpPacketLogWriter(const std::string& conn_str, const PacketLogConfig& config, 
                          ConnectionAcquirer acquire_conn = nullptr,
                          ConnectionReleaser release_conn = nullptr);
    ~DbHttpPacketLogWriter();
    void add_http_packet_log(HttpPacketLogEntry* entry) override;
    void flush_http_packet_logs() override;
    void start();
    void stop();
    
    // HttpPacketLogPool 접근 인터페이스
    HttpPacketLogEntry* acquire_entry();
    void release_entry(HttpPacketLogEntry* entry);
private:
    void bulk_insert_http_packet_logs(const std::vector<HttpPacketLogEntryGuard>& entries);
    void cleanup_connection(PGconn* conn);
    bool save_to_binary_file(const std::vector<HttpPacketLogEntryGuard>& entries);
    std::string get_backup_filename();
    std::unique_ptr<HttpPacketLogPool> pool_;
    moodycamel::ConcurrentQueue<HttpPacketLogEntry*> buffer_;
    std::atomic<bool> running_{false};
    std::thread inserter_thread_;
    PacketLogConfig config_;
    std::string conn_str_;
    ConnectionAcquirer acquire_conn_;
    ConnectionReleaser release_conn_;
    std::future<void> last_insert_future_;
};