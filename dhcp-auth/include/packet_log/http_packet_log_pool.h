#pragma once
#include <vector>
#include <mutex>
#include "packet_log_entry.h"

class HttpPacketLogPool {
public:
    explicit HttpPacketLogPool(size_t pool_size);
    ~HttpPacketLogPool();
    HttpPacketLogEntry* acquire();  // nullptr 반환 가능 (메모리 부족 시)
    void release(HttpPacketLogEntry* entry);
private:
    std::vector<HttpPacketLogEntry*> pool_;
    std::mutex mutex_;
    size_t max_pool_size_;
};