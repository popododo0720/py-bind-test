#ifndef THREAD_POOL_H_
#define THREAD_POOL_H_

#include <vector>
#include <queue>
#include <thread>
#include <mutex>
#include <condition_variable>
#include <functional>
#include <stdexcept>
#include <cstring> // for strerror

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <sched.h>

#include "logger.h"

// 스레드를 특정 CPU 코어에 고정하는 헬퍼 함수
inline void pin_thread_to_cpu(std::thread& thread, int cpu_id) {
    cpu_set_t cpuset;
    CPU_ZERO(&cpuset);
    CPU_SET(cpu_id, &cpuset);
    int rc = pthread_setaffinity_np(thread.native_handle(), sizeof(cpu_set_t), &cpuset);
    if (rc != 0) {
        LOG_WARN("Error setting thread affinity for CPU {}: {}", cpu_id, strerror(rc));
    }
}

/**
 * @brief 간단한 스레드 풀 클래스.
 * 생성 시 지정된 수의 스레드를 생성하고, 작업 큐에 들어오는 작업들을 분배하여 처리합니다.
 */
class ThreadPool {
public:
    ThreadPool(const std::vector<int>& cpu_cores)
        :   stop_(false)
    {
        for(size_t i = 0; i < cpu_cores.size(); ++i) {
            workers_.emplace_back([this] {
                while (true) {
                    std::function<void()> task;
                    {
                        std::unique_lock<std::mutex> lock(this->queue_mutex_);
                        this->condition_.wait(lock, [this] { 
                            return this->stop_ || !this->tasks_.empty(); 
                        });
                        if (this->stop_ && this->tasks_.empty()) {
                            return;
                        }
                        task = std::move(this->tasks_.front());
                        this->tasks_.pop();
                    }
                    task();
                }
            });
            pin_thread_to_cpu(workers_.back(), cpu_cores[i]);
            LOG_DEBUG("Worker thread {} pinned to CPU {}", i, cpu_cores[i]);
        }
    }

    ~ThreadPool() {
        {
            std::unique_lock<std::mutex> lock(queue_mutex_);
            stop_ = true;
        }
        condition_.notify_all();
        for (std::thread &worker : workers_) {
            if(worker.joinable()) {
                worker.join();
            }
        }
    }

    template<class F>
    void enqueue(F&& f) {
        {
            std::unique_lock<std::mutex> lock(queue_mutex_);
            if (stop_) {
                LOG_ERROR_AND_THROW_RUNTIME("enqueue on stopped ThreadPool");
            }
            tasks_.emplace(std::forward<F>(f));
        }
        condition_.notify_one();
    }

    void stop() {
        {
            std::unique_lock<std::mutex> lock(queue_mutex_);
            stop_ = true;
        }
        condition_.notify_all();
        for (std::thread &worker : workers_) {
            if(worker.joinable()) {
                worker.join();
            }
        }
    }

private:
    std::vector<std::thread> workers_;
    std::queue<std::function<void()>> tasks_;
    std::mutex queue_mutex_;
    std::condition_variable condition_;
    bool stop_ = false;
};

#endif // THREAD_POOL_H_
