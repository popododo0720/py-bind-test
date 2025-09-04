#pragma once
#include <memory>
#include <atomic>
#include <thread>
#include <chrono>
#include <string>
#include <vector>
#include <future>
#include "ipacket_log_writer.h"
#include "../config.h" // PacketLogConfig
#include "../vendor/concurrentqueue/concurrentqueue.h"
#include "packet_log/packet_log_pool.h"
#include "packet_log/packet_log_entry_guard.h"
#include <functional>
#include <libpq-fe.h>

class DbPacketLogWriter : public IPacketLogWriter {
public:
    using ConnectionAcquirer = std::function<PGconn*()>;
    using ConnectionReleaser = std::function<void(PGconn*)>;
    
    DbPacketLogWriter(const std::string& conn_str, const PacketLogConfig& config, 
                      ConnectionAcquirer acquire_conn = nullptr,
                      ConnectionReleaser release_conn = nullptr);
    ~DbPacketLogWriter();
    void add_packet_log(PacketLogEntry* entry) override;
    void flush_packet_logs() override;
    void start();
    void stop();
    
    // PacketLogPool 접근 인터페이스
    PacketLogEntry* acquire_entry();
    void release_entry(PacketLogEntry* entry);
private:
    void bulk_insert_packet_logs(const std::vector<PacketLogEntryGuard>& entries);
    void cleanup_connection(PGconn* conn);
    bool save_to_binary_file(const std::vector<PacketLogEntryGuard>& entries);
    std::string get_backup_filename();
    std::unique_ptr<PacketLogPool> pool_;
    moodycamel::ConcurrentQueue<PacketLogEntry*> buffer_;
    std::atomic<bool> running_{false};
    std::thread inserter_thread_;
    PacketLogConfig config_;
    std::string conn_str_;
    ConnectionAcquirer acquire_conn_;
    ConnectionReleaser release_conn_;
    std::future<void> last_insert_future_;  // 전역에서 멤버 변수로 이동
}; 