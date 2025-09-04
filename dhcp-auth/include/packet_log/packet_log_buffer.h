#pragma once
#include <vector>
#include <mutex>
#include <chrono>
#include "packet_log_entry.h"

class PacketLogBuffer {
public:
    explicit PacketLogBuffer(size_t max_size);
    ~PacketLogBuffer();
    bool push(PacketLogEntry* entry);
    std::vector<PacketLogEntry*> pop_all();
    size_t size() const;
private:
    size_t max_size_;
    mutable std::mutex mutex_;
    std::vector<PacketLogEntry*> buffer_;
    std::chrono::steady_clock::time_point last_flush_time_;
    mutable std::mutex flush_mutex_;
}; 