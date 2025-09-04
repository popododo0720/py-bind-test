#pragma once

#include <iostream>
#include <format>
#include <string_view>
#include <source_location>
#include <chrono>

namespace logger {

// 로그 레벨 컴파일 타임 상수로 정의
enum class LogLevel : int {
    Debug = 0,
    Info  = 1,
    Warn  = 2,
    Error = 3
};

// 빌드 별 컴파일 타임 로그 레벨 설정
#ifndef CURRENT_LOG_LEVEL
#ifdef NDEBUG
    inline constexpr LogLevel COMPILE_TIME_LOG_LEVEL = LogLevel::Info;
#else
    inline constexpr LogLevel COMPILE_TIME_LOG_LEVEL = LogLevel::Debug;
#endif
#else
    inline constexpr LogLevel COMPILE_TIME_LOG_LEVEL = static_cast<LogLevel>(CURRENT_LOG_LEVEL);
#endif

// 로그 레벨별 로그메세지
inline constexpr std::string_view LOG_PREFIXES[] = {
    "[DEBUG] ",
    "[INFO]  ",
    "[WARN]  ",
    "[ERROR] "
};

// 컴파일 타임에 로그가 활성화확인
template<LogLevel level>
consteval bool is_log_enabled() noexcept {
    return level >= COMPILE_TIME_LOG_LEVEL;
}

// 파일명에서 경로 제거 
inline std::string_view extract_filename(std::string_view path) noexcept {
    auto pos = path.find_last_of("/\\");
    return pos == std::string_view::npos ? path : path.substr(pos + 1);
}

// 현재 시간을 YYYY-MM-DD HH:MM:SS 형태로 포맷팅
inline std::string format_timestamp() noexcept {
    try {
        auto now = std::chrono::system_clock::now();
        auto time_t = std::chrono::system_clock::to_time_t(now);
        std::tm* tm = std::localtime(&time_t);
        return std::format("{:04d}-{:02d}-{:02d} {:02d}:{:02d}:{:02d}", 
                          tm->tm_year + 1900, tm->tm_mon + 1, tm->tm_mday,
                          tm->tm_hour, tm->tm_min, tm->tm_sec);
    } catch (...) {
        return "0000-00-00 00:00:00";
    }
}

// 로깅
template<LogLevel level>
inline void log_impl(std::string_view fmt, 
                    const std::source_location& loc = std::source_location::current()) noexcept {
    
    // 컴파일 타임 로그 레벨 체크 - 비활성화 로그 제거
    if constexpr (is_log_enabled<level>()) {
        try {
            // 파일명 추출
            auto filename = extract_filename(loc.file_name());
            
            // 출력 스트림 선택 (경고/에러는 stderr)
            auto& stream = (level >= LogLevel::Warn) ? std::cerr : std::cout;
            
            // 로그 메시지 출력 (인자 없는 경우)
            stream << LOG_PREFIXES[static_cast<int>(level)]
                   << format_timestamp() << ' '
                   << filename << ':' << loc.line() << ": " 
                   << fmt << '\n';
            
            // 에러 로그 즉시 flush
            if constexpr (level >= LogLevel::Error) {
                stream.flush();
            }
        } catch (...) {
            // 로그 실패 시에도 프로그램이 죽지 않도록 예외 무시
        }
    }
}

// 로깅 - 포맷 인자가 있는 버전
template<LogLevel level, typename... Args>
inline void log_impl(std::format_string<Args...> fmt, 
                    const std::source_location& loc,
                    Args&&... args) noexcept {
    
    // 컴파일 타임 로그 레벨 체크 - 비활성화 로그 제거
    if constexpr (is_log_enabled<level>()) {
        try {
            // 파일명 추출
            auto filename = extract_filename(loc.file_name());
            
            // 출력 스트림 선택 (경고/에러는 stderr)
            auto& stream = (level >= LogLevel::Warn) ? std::cerr : std::cout;
            
            // 로그 메시지 출력 
            stream << LOG_PREFIXES[static_cast<int>(level)]
                   << format_timestamp() << ' '
                   << filename << ':' << loc.line() << ": " 
                   << std::format(fmt, std::forward<Args>(args)...) << '\n';
            
            // 에러 로그 즉시 flush
            if constexpr (level >= LogLevel::Error) {
                stream.flush();
            }
        } catch (...) {
            // 로그 실패 시에도 프로그램이 죽지 않도록 예외 무시
        }
    }
}

// 매크로에서 사용할 헬퍼 구조체
template<LogLevel level>
struct LogHelper {
    const std::source_location loc;
    
    explicit LogHelper(const std::source_location& l) : loc(l) {}
    
    // 인자 없는 버전
    void operator()(std::string_view fmt) const noexcept {
        log_impl<level>(fmt, loc);
    }
    
    // 포맷 인자가 있는 버전
    template<typename... Args>
    void operator()(std::format_string<Args...> fmt, Args&&... args) const noexcept {
        log_impl<level>(fmt, loc, std::forward<Args>(args)...);
    }
};

// 매크로에서 사용할 헬퍼 함수들
inline LogHelper<LogLevel::Debug> debug_with_location(const std::source_location& loc) noexcept {
    return LogHelper<LogLevel::Debug>(loc);
}

inline LogHelper<LogLevel::Info> info_with_location(const std::source_location& loc) noexcept {
    return LogHelper<LogLevel::Info>(loc);
}

inline LogHelper<LogLevel::Warn> warn_with_location(const std::source_location& loc) noexcept {
    return LogHelper<LogLevel::Warn>(loc);
}

inline LogHelper<LogLevel::Error> error_with_location(const std::source_location& loc) noexcept {
    return LogHelper<LogLevel::Error>(loc);
}

// 인자 없는 버전 
inline void debug(std::string_view fmt, const std::source_location& loc = std::source_location::current()) noexcept {
    log_impl<LogLevel::Debug>(fmt, loc);
}

inline void info(std::string_view fmt, const std::source_location& loc = std::source_location::current()) noexcept {
    log_impl<LogLevel::Info>(fmt, loc);
}

inline void warn(std::string_view fmt, const std::source_location& loc = std::source_location::current()) noexcept {
    log_impl<LogLevel::Warn>(fmt, loc);
}

inline void error(std::string_view fmt, const std::source_location& loc = std::source_location::current()) noexcept {
    log_impl<LogLevel::Error>(fmt, loc);
}

// 포맷 인자가 있는 버전 
template<typename... Args>
inline void debug(std::format_string<Args...> fmt, Args&&... args) noexcept {
    log_impl<LogLevel::Debug>(fmt, std::source_location::current(), std::forward<Args>(args)...);
}

template<typename... Args>
inline void info(std::format_string<Args...> fmt, Args&&... args) noexcept {
    log_impl<LogLevel::Info>(fmt, std::source_location::current(), std::forward<Args>(args)...);
}

template<typename... Args>
inline void warn(std::format_string<Args...> fmt, Args&&... args) noexcept {
    log_impl<LogLevel::Warn>(fmt, std::source_location::current(), std::forward<Args>(args)...);
}

template<typename... Args>
inline void error(std::format_string<Args...> fmt, Args&&... args) noexcept {
    log_impl<LogLevel::Error>(fmt, std::source_location::current(), std::forward<Args>(args)...);
}

} // namespace logger

// 편의 매크로 - 함수 객체를 사용하여 source_location 캡처
#define LOG_DEBUG(...) logger::debug_with_location(std::source_location::current())(__VA_ARGS__)
#define LOG_INFO(...)  logger::info_with_location(std::source_location::current())(__VA_ARGS__)
#define LOG_WARN(...)  logger::warn_with_location(std::source_location::current())(__VA_ARGS__)
#define LOG_ERROR(...) logger::error_with_location(std::source_location::current())(__VA_ARGS__)

// 조건부 로그 매크로 (특정 조건에서만 로그)
#define LOG_DEBUG_IF(cond, ...) do { if (cond) LOG_DEBUG(__VA_ARGS__); } while(0)
#define LOG_INFO_IF(cond, ...)  do { if (cond) LOG_INFO(__VA_ARGS__); } while(0)
#define LOG_WARN_IF(cond, ...)  do { if (cond) LOG_WARN(__VA_ARGS__); } while(0)
#define LOG_ERROR_IF(cond, ...) do { if (cond) LOG_ERROR(__VA_ARGS__); } while(0)

// 로그 후 예외를 던지는 매크로
#define LOG_ERROR_AND_THROW(exception_type, msg, ...) do { \
    LOG_ERROR(msg, ##__VA_ARGS__); \
    throw exception_type(std::format(msg, ##__VA_ARGS__)); \
} while(0)

// 런타임 에러 전용 매크로
#define LOG_ERROR_AND_THROW_RUNTIME(msg, ...) \
    LOG_ERROR_AND_THROW(std::runtime_error, msg, ##__VA_ARGS__)

// 성능 측정용 RAII 로거
namespace logger {
class ScopedTimer {
private:
    std::string_view name_;
    std::chrono::high_resolution_clock::time_point start_;
    
public:
    explicit ScopedTimer(std::string_view name) noexcept 
        : name_(name), start_(std::chrono::high_resolution_clock::now()) {}
    
    ~ScopedTimer() noexcept {
        if constexpr (is_log_enabled<LogLevel::Debug>()) {
            auto end = std::chrono::high_resolution_clock::now();
            auto duration = std::chrono::duration_cast<std::chrono::microseconds>(end - start_);
            debug("{} took {} μs", name_, duration.count());
        }
    }
};
} // namespace logger

#define LOG_SCOPE_TIMER(name) logger::ScopedTimer _timer(name)
#define LOG_FUNCTION_TIMER() LOG_SCOPE_TIMER(__FUNCTION__)