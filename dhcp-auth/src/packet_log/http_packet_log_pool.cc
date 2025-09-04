#include "packet_log/http_packet_log_pool.h"
#include "logger.h"

HttpPacketLogPool::HttpPacketLogPool(size_t pool_size) : max_pool_size_(pool_size) {
    LOG_DEBUG("HttpPacketLogPool 초기화 시작: pool_size={}", pool_size);
    std::lock_guard<std::mutex> lock(mutex_);
    pool_.reserve(pool_size);
    for (size_t i = 0; i < pool_size; ++i) {
        pool_.push_back(new HttpPacketLogEntry());
    }
    LOG_DEBUG("HttpPacketLogPool 초기화 완료: 실제 크기={}", pool_.size());
}

HttpPacketLogPool::~HttpPacketLogPool() {
    std::lock_guard<std::mutex> lock(mutex_);
    for (auto* entry : pool_) {
        delete entry;
    }
    pool_.clear();
}

HttpPacketLogEntry* HttpPacketLogPool::acquire() {
    std::lock_guard<std::mutex> lock(mutex_);
    
    if (!pool_.empty()) {
        // 풀에서 가져오기 (우선순위 1)
        HttpPacketLogEntry* entry = pool_.back();
        pool_.pop_back();
        return entry;
    } else {
        // 풀이 비어있으면 새로 생성 (우선순위 2)
        LOG_DEBUG("HttpPacketLogPool::acquire: 풀이 비어있어 새 엔트리 생성");
        try {
            return new HttpPacketLogEntry();
        } catch (const std::bad_alloc& e) {
            LOG_ERROR("HttpPacketLogPool::acquire: 메모리 할당 실패 - {}", e.what());
            return nullptr;
        } catch (...) {
            LOG_ERROR("HttpPacketLogPool::acquire: 새 엔트리 생성 중 알 수 없는 예외 발생");
            return nullptr;
        }
    }
}

void HttpPacketLogPool::release(HttpPacketLogEntry* entry) {
    if (!entry) return;
    entry->timestamp.clear();
    entry->src_addr.clear();
    entry->src_port = 0;
    entry->dst_addr.clear();
    entry->dst_port = 0;
    entry->is_tls = 0;
    entry->engine_mode = 0;
    entry->is_rejected = 0;
    entry->host.clear();
    entry->url.clear();
    
    std::lock_guard<std::mutex> lock(mutex_);
    if (pool_.size() < max_pool_size_) {
        pool_.push_back(entry);
    } else {
        delete entry;
        LOG_DEBUG("HttpPacketLogPool::release: 풀 크기 초과로 엔트리 삭제, 현재 풀 크기={}", pool_.size());
    }
}