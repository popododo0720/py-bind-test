#include "packet_log/packet_log_buffer.h"
#include "logger.h"
#include <mutex>

PacketLogBuffer::PacketLogBuffer(size_t max_size)
    : max_size_(max_size), last_flush_time_(std::chrono::steady_clock::now()) {
    buffer_.reserve(max_size);
}

PacketLogBuffer::~PacketLogBuffer() {
    if (!buffer_.empty()) {
        LOG_ERROR("PacketLogBuffer 소멸 시 {}개의 로그가 남아있습니다", buffer_.size());
    }
}

bool PacketLogBuffer::push(PacketLogEntry* entry) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (buffer_.size() >= max_size_) {
        LOG_ERROR_AND_THROW_RUNTIME("PacketLogBuffer::push: 버퍼가 가득 참 (크기: {}/{})", buffer_.size(), max_size_);
    }
    buffer_.push_back(entry);
    return true;
}

std::vector<PacketLogEntry*> PacketLogBuffer::pop_all() {
    std::lock_guard<std::mutex> lock(mutex_);
    std::vector<PacketLogEntry*> result;
    result.swap(buffer_);
    {
        std::lock_guard<std::mutex> flush_lock(flush_mutex_);
        last_flush_time_ = std::chrono::steady_clock::now();
    }
    return result;
}

size_t PacketLogBuffer::size() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return buffer_.size();
} 