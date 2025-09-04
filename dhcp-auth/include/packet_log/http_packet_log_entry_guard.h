#pragma once
#include "packet_log_entry.h"
#include "http_packet_log_pool.h"

class HttpPacketLogEntryGuard {
private:
    HttpPacketLogPool* pool_;
    HttpPacketLogEntry* entry_;

public:
    HttpPacketLogEntryGuard(HttpPacketLogPool* pool, HttpPacketLogEntry* entry) 
        : pool_(pool), entry_(entry) {
        // entry가 nullptr이어도 안전하게 처리 (소멸자에서 체크함)
    }
    
    // 이동 생성자
    HttpPacketLogEntryGuard(HttpPacketLogEntryGuard&& other) noexcept 
        : pool_(other.pool_), entry_(other.entry_) {
        other.pool_ = nullptr;
        other.entry_ = nullptr;
    }
    
    // 이동 할당 연산자
    HttpPacketLogEntryGuard& operator=(HttpPacketLogEntryGuard&& other) noexcept {
        if (this != &other) {
            // 기존 리소스 해제
            if (pool_ && entry_) {
                pool_->release(entry_);
            }
            
            pool_ = other.pool_;
            entry_ = other.entry_;
            other.pool_ = nullptr;
            other.entry_ = nullptr;
        }
        return *this;
    }
    
    // 복사 생성자/할당 연산자 삭제
    HttpPacketLogEntryGuard(const HttpPacketLogEntryGuard&) = delete;
    HttpPacketLogEntryGuard& operator=(const HttpPacketLogEntryGuard&) = delete;
    
    ~HttpPacketLogEntryGuard() {
        if (pool_ && entry_) {
            pool_->release(entry_);
        }
    }
    
    HttpPacketLogEntry* get() const { return entry_; }
    
    HttpPacketLogEntry* release() { 
        auto* tmp = entry_; 
        entry_ = nullptr; 
        return tmp; 
    }
    
    bool valid() const { return entry_ != nullptr; }
};