#pragma once
#include <vector>
#include <mutex>
#include "packet_log_entry.h"

class PacketLogPool {
public:
    explicit PacketLogPool(size_t pool_size);
    ~PacketLogPool();
    PacketLogEntry* acquire();  // nullptr 반환 가능 (메모리 부족 시)
    void release(PacketLogEntry* entry);
private:
    std::vector<PacketLogEntry*> pool_;
    std::mutex mutex_;
    size_t max_pool_size_;
}; 