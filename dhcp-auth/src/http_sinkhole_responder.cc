#include "http_sinkhole_responder.h"
#include "logger.h"
#include <sys/socket.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <net/ethernet.h>
#include <net/if.h>
#include <linux/if_packet.h>
#include <unistd.h>
#include <cstring>
#include <vector>

HttpSinkholeResponder::HttpSinkholeResponder(const std::string& interface_name) {
    // Raw 소켓 생성
    sock_ = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
    if (sock_ < 0) {
        LOG_ERROR_AND_THROW_RUNTIME("HTTP Sinkhole Raw 소켓 생성 실패: {}", strerror(errno));
    }

    // 네트워크 인터페이스 인덱스 가져오기
    ifindex_ = if_nametoindex(interface_name.c_str());
    if (ifindex_ == 0) {
        close(sock_);
        LOG_ERROR_AND_THROW_RUNTIME("HTTP Sinkhole 인터페이스 '{}' 인덱스 가져오기 실패: {}", interface_name, strerror(errno));
    }

    LOG_INFO("HTTP Sinkhole Responder 초기화 완료: 인터페이스={}, ifindex={}", interface_name, ifindex_);
}

HttpSinkholeResponder::~HttpSinkholeResponder() {
    if (sock_ >= 0) {
        close(sock_);
    }
}

void HttpSinkholeResponder::send_http_block_response(const struct http_event* event, const ParsedHttpInfo& http_info) {
    // 스타일 있는 HTML 차단 페이지 생성 (MTU 고려하여 압축)
    std::string body_content = 
        "<!DOCTYPE html>"
        "<html><head><meta charset='UTF-8'><title>차단</title>"
        "<style>body{font-family:Arial;background:linear-gradient(135deg,#f5f5f5,#e0e0e0);padding:20px;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0}"
        ".container{width:100%;max-width:700px;background:#fff;padding:40px;border-radius:12px;box-shadow:0 4px 20px rgba(0,0,0,0.1);text-align:center}"
        "h1{color:#E74C3C;margin-bottom:20px;font-size:2.2em}p{color:#555;margin-bottom:15px;line-height:1.6}</style></head>"
        "<body><div class='container'>"
        "<h1>접속이 차단되었습니다</h1>"
        "<p>정책을 위반하여 요청하신 사이트에 대한 접속이 차단되었습니다.</p>"
        "<p><strong>차단된 사이트:</strong> " + http_info.host + "</p>"
        "<p><strong>요청 경로:</strong> " + http_info.uri + "</p>"
        "<p><strong>요청 메소드:</strong> " + std::string(http_info.method) + "</p>"
        "<p>더 자세한 사항은 네트워크 관리자에게 문의해주세요.</p>"
        "</div></body></html>";
    
    std::string http_response = 
        "HTTP/1.1 403 Forbidden\r\n"
        "Content-Type: text/html; charset=utf-8\r\n"
        "Connection: close\r\n"
        "Content-Length: " + std::to_string(body_content.length()) + "\r\n"
        "\r\n" + body_content;

    // 패킷 버퍼 할당 (동적으로 계산)
    size_t packet_size = sizeof(struct ethhdr) + sizeof(struct iphdr) + sizeof(struct tcphdr) + http_response.length();
    std::vector<char> packet(packet_size);
    memset(packet.data(), 0, packet_size);

    // 이더넷 헤더 설정 (응답: dest <-> src 교체)
    struct ethhdr* eth_header = (struct ethhdr*)packet.data();
    memcpy(eth_header->h_dest, event->smac, ETH_ALEN);   // 원본 소스가 목적지로
    memcpy(eth_header->h_source, event->dmac, ETH_ALEN); // 원본 목적지가 소스로
    eth_header->h_proto = event->h_proto;

    // IP 헤더 설정 (응답: src <-> dest 교체)
    struct iphdr* ip_header = (struct iphdr*)((char*)eth_header + sizeof(struct ethhdr));
    ip_header->version = 4;
    ip_header->ihl = 5;
    ip_header->tos = 0;
    ip_header->tot_len = htons(sizeof(struct iphdr) + sizeof(struct tcphdr) + http_response.length());
    ip_header->id = htons(12345);
    ip_header->frag_off = 0;
    ip_header->ttl = 64;
    ip_header->protocol = IPPROTO_TCP;
    ip_header->saddr = event->daddr; // 원본 목적지가 소스로
    ip_header->daddr = event->saddr; // 원본 소스가 목적지로
    ip_header->check = 0;
    ip_header->check = calculate_checksum((unsigned short*)ip_header, sizeof(struct iphdr));

    // TCP 헤더 설정 (응답: sport <-> dport 교체)
    struct tcphdr* tcp_header = (struct tcphdr*)((char*)ip_header + sizeof(struct iphdr));
    tcp_header->source = event->dport; // 원본 목적지 포트가 소스로
    tcp_header->dest = event->sport;   // 원본 소스 포트가 목적지로
    tcp_header->seq = event->ack_seq;  // 요청의 ACK가 응답의 SEQ
    tcp_header->ack_seq = htonl(ntohl(event->seq) + event->original_payload_len); // 요청의 SEQ + HTTP 요청 길이
    tcp_header->doff = 5;
    tcp_header->fin = 0;
    tcp_header->syn = 0;
    tcp_header->rst = 0;
    tcp_header->psh = 1;
    tcp_header->ack = 1;
    tcp_header->urg = 0;
    tcp_header->window = htons(8192);
    tcp_header->check = 0;
    tcp_header->urg_ptr = 0;

    // HTTP 응답 데이터 복사
    memcpy((char*)tcp_header + sizeof(struct tcphdr), http_response.c_str(), http_response.length());

    // TCP 체크섬 계산
    struct in_addr src_addr, dest_addr;
    src_addr.s_addr = event->daddr;
    dest_addr.s_addr = event->saddr;
    tcp_header->check = calculate_tcp_checksum(src_addr, dest_addr, tcp_header, 
                                             sizeof(struct tcphdr) + http_response.length());

    // 패킷 전송
    struct sockaddr_ll dest_addr_ll;
    memset(&dest_addr_ll, 0, sizeof(dest_addr_ll));
    dest_addr_ll.sll_family = AF_PACKET;
    dest_addr_ll.sll_ifindex = ifindex_;
    dest_addr_ll.sll_halen = ETH_ALEN;
    memcpy(dest_addr_ll.sll_addr, event->smac, ETH_ALEN);

    ssize_t sent = sendto(sock_, packet.data(), packet_size, 0, 
                         (struct sockaddr*)&dest_addr_ll, sizeof(dest_addr_ll));
    if (sent < 0) {
        LOG_ERROR("HTTP 차단 응답 전송 실패: {}", strerror(errno));
    } else {
        LOG_DEBUG("HTTP 차단 응답 전송 완료: {} bytes", sent);
    }
}

void HttpSinkholeResponder::send_https_rst_response(const struct http_event* event) {
    // TCP RST 패킷 생성
    constexpr size_t packet_size = sizeof(struct ethhdr) + sizeof(struct iphdr) + sizeof(struct tcphdr);
    std::vector<char> packet(packet_size);
    memset(packet.data(), 0, packet_size);

    // 이더넷 헤더 설정 (응답: dest <-> src 교체)
    struct ethhdr* eth_header = (struct ethhdr*)packet.data();
    memcpy(eth_header->h_dest, event->smac, ETH_ALEN);
    memcpy(eth_header->h_source, event->dmac, ETH_ALEN);
    eth_header->h_proto = event->h_proto;

    // IP 헤더 설정 (응답: src <-> dest 교체)
    struct iphdr* ip_header = (struct iphdr*)((char*)eth_header + sizeof(struct ethhdr));
    ip_header->version = 4;
    ip_header->ihl = 5;
    ip_header->tos = 0;
    ip_header->tot_len = htons(sizeof(struct iphdr) + sizeof(struct tcphdr));
    ip_header->id = htons(12345);
    ip_header->frag_off = 0;
    ip_header->ttl = 64;
    ip_header->protocol = IPPROTO_TCP;
    ip_header->saddr = event->daddr;
    ip_header->daddr = event->saddr;
    ip_header->check = 0;
    ip_header->check = calculate_checksum((unsigned short*)ip_header, sizeof(struct iphdr));

    // TCP RST 헤더 설정
    struct tcphdr* tcp_header = (struct tcphdr*)((char*)ip_header + sizeof(struct iphdr));
    tcp_header->source = event->dport;
    tcp_header->dest = event->sport;
    tcp_header->seq = event->ack_seq;  // 요청의 ACK가 응답의 SEQ
    // uint32_t payload_len_for_ack = event->original_payload_len;
    // payload_len_for_ack -= 5; // Subtract TLS record header length
    tcp_header->ack_seq = htonl(ntohl(event->seq) + event->original_payload_len - 5);
    tcp_header->doff = 5;
    tcp_header->fin = 0;
    tcp_header->syn = 0;
    tcp_header->rst = 1; // RST 플래그 설정
    tcp_header->psh = 0;
    tcp_header->ack = 1;
    tcp_header->urg = 0;
    tcp_header->window = 0;
    tcp_header->check = 0;
    tcp_header->urg_ptr = 0;

    // TCP 체크섬 계산
    struct in_addr src_addr, dest_addr;
    src_addr.s_addr = event->daddr;
    dest_addr.s_addr = event->saddr;
    tcp_header->check = calculate_tcp_checksum(src_addr, dest_addr, tcp_header, sizeof(struct tcphdr));

    // 패킷 전송
    struct sockaddr_ll dest_addr_ll;
    memset(&dest_addr_ll, 0, sizeof(dest_addr_ll));
    dest_addr_ll.sll_family = AF_PACKET;
    dest_addr_ll.sll_ifindex = ifindex_;
    dest_addr_ll.sll_halen = ETH_ALEN;
    memcpy(dest_addr_ll.sll_addr, event->smac, ETH_ALEN);

    ssize_t sent = sendto(sock_, packet.data(), packet_size, 0, 
                         (struct sockaddr*)&dest_addr_ll, sizeof(dest_addr_ll));
    if (sent < 0) {
        LOG_ERROR("HTTPS RST 응답 전송 실패: {}", strerror(errno));
    } else {
        LOG_DEBUG("HTTPS RST 응답 전송 완료: {} bytes", sent);
    }
}

unsigned short HttpSinkholeResponder::calculate_checksum(unsigned short *ptr, int nbytes) {
    long sum = 0;
    unsigned short oddbyte;

    while (nbytes > 1) {
        sum += *ptr++;
        nbytes -= 2;
    }

    if (nbytes == 1) {
        oddbyte = 0;
        *((unsigned char*)&oddbyte) = *(unsigned char*)ptr;
        sum += oddbyte;
    }

    sum = (sum >> 16) + (sum & 0xffff);
    sum += (sum >> 16);
    return (unsigned short)~sum;
}

unsigned short HttpSinkholeResponder::calculate_tcp_checksum(struct in_addr src_addr, struct in_addr dest_addr, 
                                                           struct tcphdr* tcp_header, int tcp_len) {
    // TCP 의사 헤더 + TCP 헤더 + 데이터
    struct {
        uint32_t src_addr;
        uint32_t dest_addr;
        uint8_t placeholder;
        uint8_t protocol;
        uint16_t tcp_length;
    } pseudo_header;

    pseudo_header.src_addr = src_addr.s_addr;
    pseudo_header.dest_addr = dest_addr.s_addr;
    pseudo_header.placeholder = 0;
    pseudo_header.protocol = IPPROTO_TCP;
    pseudo_header.tcp_length = htons(tcp_len);

    // 전체 길이 계산
    int total_len = sizeof(pseudo_header) + tcp_len;
    char* checksum_buffer = new char[total_len];

    // 의사 헤더 복사
    memcpy(checksum_buffer, &pseudo_header, sizeof(pseudo_header));
    // TCP 헤더 + 데이터 복사
    memcpy(checksum_buffer + sizeof(pseudo_header), tcp_header, tcp_len);

    unsigned short checksum = calculate_checksum((unsigned short*)checksum_buffer, total_len);
    delete[] checksum_buffer;

    return checksum;
}