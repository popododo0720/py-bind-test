#include "mirror/include/ring_buffer_reader.h"
#include "mirror/bpf/xdp_filter.skel.h"
#include <iostream>
#include <cstring>
#include <arpa/inet.h>
#include <unistd.h>
#include <signal.h>
#include <net/if.h>
#include <linux/if_link.h>
#include <errno.h>

static volatile bool global_stop_flag = false;

static void signal_handler(int sig) {
    global_stop_flag = true;
}

static int handle_ring_buffer_event(void *ctx, void *data, size_t data_sz) {
    auto callback = static_cast<std::function<void(const packet_data&)>*>(ctx);
    const packet_data *pkt = static_cast<const packet_data*>(data);
    
    if (data_sz >= sizeof(packet_data)) {
        (*callback)(*pkt);
    }
    return 0;
}

RingBufferReader::RingBufferReader() 
    : skel_(nullptr, nullptr), rb(nullptr), running(false) {
}

RingBufferReader::~RingBufferReader() {
    cleanup();
}

int RingBufferReader::load_and_attach(const std::string& interface, const std::string& bpf_prog_path) {
    // BPF skeleton 열기 및 로드
    struct xdp_filter_bpf* skel_raw = xdp_filter_bpf__open();
    if (!skel_raw) {
        std::cerr << "Failed to open BPF skeleton" << std::endl;
        return -1;
    }
    
    // unique_ptr로 관리
    skel_.reset(skel_raw);
    skel_.get_deleter() = [](xdp_filter_bpf* s) { xdp_filter_bpf__destroy(s); };
    
    if (xdp_filter_bpf__load(skel_.get()) != 0) {
        std::cerr << "Failed to load BPF skeleton" << std::endl;
        return -1;
    }

    // 네트워크 인터페이스에 XDP 프로그램 연결
    int ifindex = if_nametoindex(interface.c_str());
    if (ifindex == 0) {
        std::cerr << "Failed to get interface index for " << interface << std::endl;
        return -1;
    }

    skel_->links.xdp_filter = bpf_program__attach_xdp(skel_->progs.xdp_filter, ifindex);
    if (!skel_->links.xdp_filter) {
        std::cerr << "Failed to attach XDP program: " << strerror(errno) << std::endl;
        return -1;
    }
    
    std::cout << "XDP program attached to " << interface << std::endl;
    return 0;
}

int RingBufferReader::start_reading(std::function<void(const packet_data&)> callback) {
    if (!skel_) {
        std::cerr << "BPF skeleton not loaded" << std::endl;
        return -1;
    }
    
    // 링버퍼 생성
    rb = ring_buffer__new(bpf_map__fd(skel_->maps.rb), handle_ring_buffer_event, &callback, nullptr);
    if (!rb) {
        std::cerr << "Failed to create ring buffer" << std::endl;
        return -1;
    }
    
    running = true;
    global_stop_flag = false;
    
    // 시그널 핸들러 등록
    signal(SIGINT, signal_handler);
    signal(SIGTERM, signal_handler);
    
    std::cout << "Starting packet capture... (Press Ctrl+C to stop)" << std::endl;
    
    // 링버퍼에서 이벤트 읽기 (블로킹)
    while (running && !global_stop_flag) {
        int ret = ring_buffer__poll(rb, 100); // 100ms timeout
        if (ret < 0) {
            if (ret != -EINTR) {
                std::cerr << "Error polling ring buffer: " << ret << std::endl;
                break;
            }
        }
    }
    
    running = false;
    return 0;
}

void RingBufferReader::stop_reading() {
    running = false;
    global_stop_flag = true;
}

void RingBufferReader::print_packet(const packet_data& pkt) {
    char src_ip_str[INET_ADDRSTRLEN];
    char dst_ip_str[INET_ADDRSTRLEN];
    
    inet_ntop(AF_INET, &pkt.src_ip, src_ip_str, INET_ADDRSTRLEN);
    inet_ntop(AF_INET, &pkt.dst_ip, dst_ip_str, INET_ADDRSTRLEN);
    
    const char* protocol_str = "";
    switch (pkt.protocol) {
        case 6: protocol_str = "TCP"; break;
        case 17: protocol_str = "UDP"; break;
        default: protocol_str = "UNKNOWN"; break;
    }
    
    std::string service = "";
    if (pkt.src_port == 53 || pkt.dst_port == 53) service = "DNS";
    else if (pkt.src_port == 80 || pkt.dst_port == 80) service = "HTTP";
    else if (pkt.src_port == 443 || pkt.dst_port == 443) service = "HTTPS";
    
    std::cout << "[" << service << "] " 
              << src_ip_str << ":" << pkt.src_port 
              << " -> " << dst_ip_str << ":" << pkt.dst_port
              << " (" << protocol_str << ", " << pkt.packet_len << " bytes)" << std::endl;
}

void RingBufferReader::cleanup() {
    if (rb) {
        ring_buffer__free(rb);
        rb = nullptr;
    }
    
    // skeleton은 unique_ptr의 소멸자가 자동으로 처리
    skel_.reset();
    
    running = false;
}