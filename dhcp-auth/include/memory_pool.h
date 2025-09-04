#ifndef MEMORY_POOL_H
#define MEMORY_POOL_H

#include <vector>
#include <queue>
#include <memory>
#include <mutex>
#include <condition_variable>

#include "common.h"

// dns_event 객체를 위한 스레드 안전 메모리 풀
template<typename T>
class MemoryPool {
public:
    explicit MemoryPool(size_t size) {
        for (size_t i = 0; i < size; ++i) {
            pool_.push(new T());
        }
    }

    ~MemoryPool() {
        while (!pool_.empty()) {
            delete pool_.front();
            pool_.pop();
        }
    }

    // 풀에서 객체를 가져옴 (Blocking)
    T* acquire() {
        std::unique_lock<std::mutex> lock(mutex_);
        condition_.wait(lock, [this] { return !pool_.empty(); });
        T* event = pool_.front();
        pool_.pop();
        return event;
    }

    // 사용한 객체를 풀에 반납
    void release(T* event) {
        std::unique_lock<std::mutex> lock(mutex_);
        pool_.push(event);
        condition_.notify_one();
    }

private:
    std::queue<T*> pool_;
    std::mutex mutex_;
    std::condition_variable condition_;
};

#endif // MEMORY_POOL_H
