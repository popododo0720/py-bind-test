#pragma once

#include <sys/resource.h>  // setrlimit, struct rlimit
#include <errno.h>         // errno
#include <cstring>         // strerror
#include <csignal>         // signal
#include <memory>          // *_ptr
#include <filesystem>      // path
#include <atomic>          // atomic
#include <thread>          // thread
#include <vector>          // vector
#include <numeric>         // iota
#include <netinet/in.h>    // IPPROTO_*
#include <arpa/inet.h>     // inet_ntop, AF_INET, INET_ADDRSTRLEN
#include <net/if.h>        // if_nametoindex
#include <endian.h>        // ntohs 
#include <sstream>         // stringstream
#include <iomanip>         // setfill, setw
#include <string>          // string
#include <sys/ioctl.h>
#include <unistd.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>

#include "xdp_filter.skel.h"
#include "logger.h"
#include "config.h"
#include "common.h"
#include "thread_pool.h"
#include "memory_pool.h"
#include "dns_sinkhole_responder.h"
#include "http_sinkhole_responder.h"
#include "block_page/block_page_responder.h"
#include "db_manager.h"

// dns 쿼리 파싱 구조체
struct ParsedDnsInfo {
    __u16 tx_id; // 네트워크 바이트 오더
    std::vector<std::pair<int, std::string>> questions; // {original_offset_in_query, qname_str}
    int query_header_and_questions_length; // 원본 DNS 쿼리에서 헤더+질문 섹션의 총 길이 (TCP 2바이트 길이 필드 제외)
    bool valid;
};

// 전역 원자 변수: 애플리케이션의 실행 상태를 제어합니다.
extern std::atomic<bool> g_running;

class XdpApplication {
public:
    explicit XdpApplication(const Config& config);
    ~XdpApplication();

    void run();
    void stop();

private:
    const Config& config_;
    std::unique_ptr<xdp_filter_bpf, decltype(&xdp_filter_bpf__destroy)> skel_{nullptr, &xdp_filter_bpf__destroy};
    struct ring_buffer* rb_dns_ = nullptr;
    struct ring_buffer* rb_http_ = nullptr;
    std::unique_ptr<ThreadPool> thread_pool_;
    std::unique_ptr<DnsSinkholeResponder> responder_;
    std::unique_ptr<HttpSinkholeResponder> http_responder_;
    std::unique_ptr<MemoryPool<dns_event>> dns_memory_pool_;
    std::unique_ptr<MemoryPool<http_event>> http_memory_pool_;
    std::unique_ptr<BlockPageResponder> block_page_responder_;
    std::unique_ptr<DbManager> db_manager_;

    void initialize();
    void main_loop();
    void cleanup();
    
    // BPF 링버퍼 콜백 함수 (static)
    static int handle_dns_event_callback(void *ctx, void *data, size_t size);
    // BPF 링버퍼 콜백 함수 (static)
    static int handle_http_event_callback(void *ctx, void *data, size_t size);
    
    // 헬퍼 함수들
    std::string mac_to_string(const __u8* mac);
    std::string bytes_to_hex_string(const __u8* bytes, size_t len);
    
    // 이벤트 처리 함수들
    void handle_dns_event(const dns_event* event);
    void handle_http_event(const http_event* event);
    void parse_dns_questions(const dns_event* event, ParsedDnsInfo& dns_info);
    ParsedHttpInfo parse_http_request(const http_event* event);
    ParsedHttpInfo parse_tls_sni(const http_event* event);
    void print_log(const dns_event* event, int engine_mode);

    // === uptime 기록용 쓰레드 및 함수 ===
    std::thread uptime_thread_;
    void start_uptime_reporter();

    // === 패킷 로그 DB 추가 함수 ===
    void add_dns_packet_log_to_db(const dns_event* event, int engine_mode, int is_rejected, const ParsedDnsInfo& dns_info);
    void add_http_packet_log_to_db(const http_event* event, int engine_mode, int is_rejected, const ParsedHttpInfo& http_info);
};