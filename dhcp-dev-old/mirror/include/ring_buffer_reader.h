#ifndef RING_BUFFER_READER_H
#define RING_BUFFER_READER_H

#include <string>
#include <functional>
#include <memory>
#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include "common.h"

// Forward declaration for BPF skeleton
struct xdp_filter_bpf;

class RingBufferReader {
private:
    std::unique_ptr<xdp_filter_bpf, void(*)(xdp_filter_bpf*)> skel_;
    struct ring_buffer *rb;
    bool running;

public:
    RingBufferReader();
    ~RingBufferReader();
    
    // XDP 프로그램 로드 및 attach
    int load_and_attach(const std::string& interface, const std::string& bpf_prog_path);
    
    // 링버퍼에서 데이터 읽기 시작 (블로킹)
    int start_reading(std::function<void(const packet_data&)> callback);
    
    // 읽기 중단
    void stop_reading();
    
    // 간단한 패킷 출력 함수
    static void print_packet(const packet_data& pkt);
    
    // 상태 확인
    bool is_running() const { return running; }
    
    // detach 및 정리
    void cleanup();
};

#endif // RING_BUFFER_READER_H