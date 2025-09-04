#include "mirror/include/ring_buffer_reader.h"
#include <iostream>
#include <string>

int cpp_main(const std::string& interface = "eth0", const std::string& bpf_prog_path = "./mirror/bpf/xdp_filter.bpf.o") {
    RingBufferReader reader;
    
    std::cout << "Starting XDP packet capture..." << std::endl;
    std::cout << "Interface: " << interface << std::endl;
    std::cout << "BPF Program: " << bpf_prog_path << std::endl;
    std::cout << "Filtering: DNS (53), HTTP (80), HTTPS (443)" << std::endl;
    std::cout << "========================================" << std::endl;
    
    // XDP 프로그램 로드 및 attach
    if (reader.load_and_attach(interface, bpf_prog_path) != 0) {
        std::cerr << "Failed to load and attach XDP program" << std::endl;
        return -1;
    }
    
    // 패킷 읽기 시작 (블로킹)
    int ret = reader.start_reading([](const packet_data& pkt) {
        RingBufferReader::print_packet(pkt);
    });
    
    std::cout << "Packet capture stopped." << std::endl;
    return ret;
}

// C++ main (standalone 실행용)
int main(int argc, char* argv[]) {
    std::string interface = "enp5s0";
    std::string bpf_prog_path = "./mirror/bpf/xdp_filter.bpf.o";
    
    if (argc > 1) {
        interface = argv[1];
    }
    if (argc > 2) {
        bpf_prog_path = argv[2];
    }
    
    return cpp_main(interface, bpf_prog_path);
}