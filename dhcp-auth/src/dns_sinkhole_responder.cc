#include "dns_sinkhole_responder.h"
#include "common.h"
#include "logger.h"

#include <cstring>
#include <stdexcept>
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <sys/socket.h>
#include <net/if.h>
#include <linux/if_packet.h> 
#include <net/ethernet.h>    
#include <sys/ioctl.h>     
#include <string.h>


/**
 * @brief TCP 체크섬 계산을 위한 가상 헤더 구조체.
 * @details TCP 체크섬은 IP 헤더의 일부 필드(출발지/목적지 주소), 프로토콜, TCP 세그먼트 길이를 포함하여 계산됩니다.
 *          이 구조체는 해당 필드들을 임시로 담는 역할을 합니다.
 */
struct pseudo_header {
    u_int32_t source_address; ///< 출발지 IP 주소
    u_int32_t dest_address;   ///< 목적지 IP 주소
    u_int8_t placeholder;     ///< 예약 필드 (0으로 채워짐)
    u_int8_t protocol;        ///< 프로토콜 번호 (TCP의 경우 6)
    u_int16_t tcp_length;     ///< TCP 헤더와 데이터의 총 길이
};

/**
 * @brief DNS Answer 레코드 구조체 (RFC 1035 형식).
 * @details DNS 응답에서 각 답변 레코드를 나타내는 구조체입니다.
 *          네트워크 바이트 순서로 직렬화되어 전송됩니다.
 */
struct dns_answer_record {
    __u8  name_ptr[2];    ///< 압축 포인터: [0xc0, offset]
    __u16 type;           ///< 레코드 타입 (A = 1)
    __u16 qclass;         ///< 클래스 (IN = 1) 
    __u32 ttl;            ///< Time To Live (초)
    __u16 rdlength;       ///< 데이터 길이 (IPv4 = 4바이트)
    __u32 rdata;          ///< 실제 데이터 (IPv4 주소)
} __attribute__((packed));


unsigned short DnsSinkholeResponder::calculate_checksum(unsigned short *ptr, int nbytes) {
    long sum = 0;
    unsigned short oddbyte;
    unsigned short answer;

    while (nbytes > 1) {
        sum += *ptr++;
        nbytes -= 2;
    }

    // 데이터 길이가 홀수일 경우, 마지막 1바이트를 처리합니다.
    if (nbytes == 1) {
        oddbyte = 0;
        *((u_char *)&oddbyte) = *(u_char *)ptr;
        sum += oddbyte;
    }

    sum = (sum >> 16) + (sum & 0xffff);
    sum += (sum >> 16);
    answer = (short)~sum;

    return answer;
}


DnsSinkholeResponder::DnsSinkholeResponder(const std::string& interface_name, const std::string& sinkhole_ip_str) {
    // 싱크홀 IP 주소 문자열을 네트워크 바이트 순서의 이진 형태로 변환합니다.
    if (inet_pton(AF_INET, sinkhole_ip_str.c_str(), &sinkhole_ip_) != 1) {
        LOG_ERROR_AND_THROW_RUNTIME("잘못된 싱크홀 IP 주소 형식입니다");
    }

    // AF_PACKET 소켓 생성
    sock_ = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
    if (sock_ < 0) {
        LOG_ERROR_AND_THROW_RUNTIME("AF_PACKET 소켓 생성 실패: {}", strerror(errno));
    }

    // 인터페이스 인덱스 가져오기
    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    strncpy(ifr.ifr_name, interface_name.c_str(), IFNAMSIZ - 1);
    if (ioctl(sock_, SIOCGIFINDEX, &ifr) < 0) {
        close(sock_);
        LOG_ERROR_AND_THROW_RUNTIME("인터페이스 인덱스를 조회 실패: {} - {}", interface_name, strerror(errno));
    }
    ifindex_ = ifr.ifr_ifindex;

    // 인터페이스에 소켓 바인딩
    if (!interface_name.empty()) {
        if (setsockopt(sock_, SOL_SOCKET, SO_BINDTODEVICE, interface_name.c_str(), interface_name.length()) < 0) {
            close(sock_);
            LOG_ERROR_AND_THROW_RUNTIME("소켓 네트워크 디바이스에 바인딩 실패: {}", strerror(errno));
        }
    }
}


DnsSinkholeResponder::~DnsSinkholeResponder() {
    if (sock_ >= 0) {
        close(sock_);
    }
}


std::string DnsSinkholeResponder::parse_qname(const __u8* buffer, int* offset, int buffer_len) {
    std::string name;
    int current_offset = *offset;
    bool jumped = false;
    int jumps = 0;
    const int MAX_JUMPS = 10; // 압축 포인터의 무한 루프를 방지하기 위한 최대 점프 횟수

    while (current_offset < buffer_len && jumps < MAX_JUMPS) {
        __u8 label_len = buffer[current_offset];

        // 레이블 길이가 0이면 도메인 이름의 끝을 의미합니다.
        if (label_len == 0) {
            current_offset++;
            break;
        }

        // 상위 2비트가 11이면 DNS 이름 압축 포인터입니다.
        if ((label_len & 0xC0) == 0xC0) {
            if (current_offset + 1 >= buffer_len) return ""; // 포인터가 잘린 잘못된 패킷

            // 2바이트 포인터에서 실제 오프셋을 계산합니다.
            int ptr_offset = ((label_len & 0x3F) << 8) | buffer[current_offset + 1];
            if (ptr_offset >= buffer_len) return ""; // 포인터가 버퍼 범위를 벗어남

            // 첫 번째 점프인 경우에만 원래 오프셋을 포인터 다음으로 업데이트합니다.
            if (!jumped) {
                *offset = current_offset + 2;
                jumped = true;
            }
            current_offset = ptr_offset; // 파싱 위치를 포인터가 가리키는 곳으로 이동합니다.
            jumps++;
        } else { // 일반적인 레이블인 경우
            if (current_offset + 1 + label_len > buffer_len) return ""; // 레이블이 버퍼 범위를 벗어남

            // 이미 이름이 있으면 점(.)을 추가하여 구분합니다.
            if (!name.empty()) {
                name.append(".");
            }
            // 레이블 길이만큼 실제 이름을 읽어와 추가합니다.
            name.append((const char*)&buffer[current_offset + 1], label_len);
            current_offset += (1 + label_len); // 오프셋을 다음 레이블로 이동합니다.
        }
    }

    // 점프를 하지 않은 경우, 현재까지 파싱한 위치로 오프셋을 업데이트합니다.
    if (!jumped) {
        *offset = current_offset;
    }

    return name;
}

void DnsSinkholeResponder::send_udp_dns_response(const struct dns_event* event, __u16 tx_id, const std::vector<std::pair<int, std::string>>& questions, int query_header_and_questions_length) {
    // event->payload는 L4 페이로드의 시작 (UDP의 경우 DNS 메시지 시작)
    // query_header_and_questions_length는 실제 DNS 메시지의 헤더+질문부 길이
    // tx_id는 네트워크 바이트 순서
    // questions는 {오프셋, qname 문자열} 리스트

    // DNS 응답 페이로드를 생성합니다.
    std::vector<__u8> res_payload;
    res_payload.reserve(DNS_QUERY_MAX_LEN);

    // 원본 쿼리의 헤더와 질문 섹션을 그대로 복사합니다. (event->payload는 UDP DNS 메시지 시작점)
    // res_payload.insert(res_payload.end(), event->payload, event->payload + query_header_and_questions_length);
    res_payload.resize(query_header_and_questions_length);
    memcpy(res_payload.data(), event->payload, query_header_and_questions_length);
    
    // 복사된 DNS 헤더를 응답에 맞게 수정합니다.
    dnshdr* res_dnsh = (dnshdr*)res_payload.data();
    res_dnsh->id = tx_id;       // 트랜잭션 ID는 파라미터에서 가져옴 (네트워크 바이트 순서)
    res_dnsh->flags = htons(0x8180);   // QR=1(응답), Opcode=0(표준쿼리), AA=0, TC=0, RD=1, RA=1(재귀가능), RCODE=0(오류없음)
    res_dnsh->ancount = htons(questions.size()); // 답변 레코드(Answer) 개수는 파싱된 질문 개수와 동일하게 설정합니다.
    res_dnsh->nscount = 0;             // 권한 서버(Authority) 레코드 개수는 0입니다.
    res_dnsh->arcount = 0;             // 추가 정보(Additional) 레코드 개수는 0입니다.

    // 각 질문에 대한 답변(Answer)을 추가합니다.
    // 모든 답변 레코드를 한 번에 할당하여 메모리 재할당을 방지합니다.
    size_t answer_section_size = questions.size() * sizeof(dns_answer_record);
    size_t current_size = res_payload.size();
    res_payload.resize(current_size + answer_section_size);
    
    // 직접 메모리에 구조체 배치 (재할당 없음)
    dns_answer_record* records = reinterpret_cast<dns_answer_record*>(
        res_payload.data() + current_size);
    
    for (size_t i = 0; i < questions.size(); ++i) {
        records[i] = {
            .name_ptr = {0xc0, static_cast<__u8>(questions[i].first)},  // 압축 포인터
            .type = htons(1),                                           // A 레코드
            .qclass = htons(1),                                         // IN 클래스  
            .ttl = htonl(60),                                           // 60초 TTL
            .rdlength = htons(4),                                       // IPv4 = 4바이트
            .rdata = sinkhole_ip_.s_addr                                // 싱크홀 IP (이미 네트워크 바이트 순서)
        };
    }
    
    // 전체 UDP/IP 응답 패킷을 조립합니다.
    __u16 res_dns_len = res_payload.size();
    __u16 res_udp_len = sizeof(udphdr) + res_dns_len;
    __u16 res_ip_len = sizeof(iphdr) + res_udp_len;

    __u16 l2_header_len = sizeof(struct ethhdr) + (event->vlan_id != 0 ? 4 : 0);
    __u16 total_packet_len = l2_header_len + res_ip_len;

    std::vector<__u8> packet(total_packet_len);
    memset(packet.data(), 0, total_packet_len);

    // L2 헤더 포인터
    struct ethhdr *eth = (struct ethhdr *)packet.data();
    __u8* current_ptr = packet.data() + sizeof(struct ethhdr);

    // 이더넷 헤더 채우기
    memcpy(eth->h_dest, event->smac, ETH_ALEN);    // 목적지 MAC은 원본 쿼리의 출발지 MAC
    memcpy(eth->h_source, event->dmac, ETH_ALEN); // 출발지 MAC은 원본 쿼리의 목적지 MAC (우리 인터페이스 MAC)

    if (event->vlan_id != 0) {
        eth->h_proto = htons(ETH_P_8021Q);
        // VLAN 태그 추가 (TCI: PCP(3bit) + DEI(1bit) + VLAN ID(12bit))
        // 여기서는 PCP, DEI는 0으로 가정
        __u16 vlan_tci = htons(event->vlan_id & 0x0FFF); // event->vlan_id는 이미 호스트 바이트 순서라고 가정
        memcpy(current_ptr, &vlan_tci, sizeof(vlan_tci));
        current_ptr += sizeof(vlan_tci);
        // Encapsulated EtherType (IP)
        __u16 inner_eth_type = htons(ETH_P_IP);
        memcpy(current_ptr, &inner_eth_type, sizeof(inner_eth_type));
        current_ptr += sizeof(inner_eth_type);
    } else {
        eth->h_proto = htons(ETH_P_IP);
    }

    // IP, UDP, DNS 페이로드 포인터 설정
    iphdr* iph = (iphdr*)current_ptr;
    udphdr* udph = (udphdr*)(current_ptr + sizeof(iphdr));
    __u8* dns_payload_ptr = current_ptr + sizeof(iphdr) + sizeof(udphdr);

    // 생성된 DNS 응답 페이로드를 패킷 버퍼에 복사합니다.
    memcpy(dns_payload_ptr, res_payload.data(), res_dns_len);

    // IP 헤더를 채웁니다.
    iph->version = 4;                  // IPv4
    iph->ihl = 5;                      // 헤더 길이 (5 * 4 = 20바이트)
    iph->tos = 0;                      // Type of Service
    iph->tot_len = htons(res_ip_len);  // 전체 패킷 길이
    iph->id = tx_id;            // ID는 원본 DNS 트랜잭션 ID를 사용합니다.
    iph->frag_off = htons(0x4000);     // 조각화하지 않음 (Don't Fragment 플래그 설정)
    iph->ttl = 64;                     // Time To Live
    iph->protocol = IPPROTO_UDP;       // 프로토콜은 UDP
    iph->saddr = event->daddr;         // 출발지 IP는 원본 쿼리의 목적지 IP가 됩니다.
    iph->daddr = event->saddr;         // 목적지 IP는 원본 쿼리의 출발지 IP가 됩니다.
    iph->check = 0;                    // 체크섬은 나중에 계산합니다.
    iph->check = calculate_checksum((unsigned short*)iph, sizeof(iphdr)); // IP 헤더 체크섬 계산

    // UDP 헤더를 채웁니다.
    udph->source = event->dport;       // 출발지 포트는 원본 쿼리의 목적지 포트가 됩니다.
    udph->dest = event->sport;         // 목적지 포트는 원본 쿼리의 출발지 포트가 됩니다.
    udph->len = htons(res_udp_len);    // UDP 헤더와 데이터의 총 길이
    udph->check = 0;                   // 체크섬은 가상 헤더와 함께 계산합니다.

    // UDP 체크섬을 계산합니다.
    pseudo_header psh;
    psh.source_address = iph->saddr;
    psh.dest_address = iph->daddr;
    psh.placeholder = 0;
    psh.protocol = IPPROTO_UDP;
    psh.tcp_length = htons(res_udp_len); // UDP에서는 이 필드를 UDP 길이로 사용합니다.

    int psize = sizeof(pseudo_header) + res_udp_len;
    std::vector<__u8> pseudogram(psize);
    memcpy(pseudogram.data(), &psh, sizeof(pseudo_header));
    memcpy(pseudogram.data() + sizeof(pseudo_header), udph, res_udp_len);
    // UDP 페이로드(DNS 응답)는 이미 udph 뒤에 위치하므로 별도 복사 필요 없음
    
    udph->check = calculate_checksum((unsigned short*)pseudogram.data(), psize);
    if (udph->check == 0) udph->check = 0xFFFF; // 체크섬 결과가 0이면 0xFFFF로 설정

    // AF_PACKET 소켓을 통해 L2 프레임을 전송합니다.
    struct sockaddr_ll socket_address;
    memset(&socket_address, 0, sizeof(socket_address));
    socket_address.sll_ifindex = ifindex_;         // 패킷을 보낼 인터페이스 인덱스
    socket_address.sll_halen = ETH_ALEN;           // MAC 주소 길이
    memcpy(socket_address.sll_addr, event->smac, ETH_ALEN); // L2 목적지 MAC 주소
    socket_address.sll_family = AF_PACKET;
    // sll_protocol은 socket() 호출 시 사용된 프로토콜(ETH_P_ALL)과 일치시키거나,
    // 커널이 프레임의 eth->h_proto에서 EtherType을 결정하도록 0으로 둘 수 있습니다.
    // eth->h_proto가 이미 설정되어 있으므로 커널이 이를 사용합니다.

    if (sendto(sock_, packet.data(), total_packet_len, 0, (struct sockaddr*)&socket_address, sizeof(socket_address)) < 0) {
        LOG_ERROR("UDP DNS 응답 전송 실패: {}", strerror(errno));
    }
}


void DnsSinkholeResponder::send_tcp_dns_response(const struct dns_event* event, __u16 tx_id, const std::vector<std::pair<int, std::string>>& questions, int query_header_and_questions_length) {
    // event->payload는 L4 페이로드의 시작 (TCP의 경우 2바이트 길이 필드 + DNS 메시지)
    // query_header_and_questions_length는 실제 DNS 메시지의 헤더+질문부 길이 (2바이트 길이 필드 제외)
    // tx_id는 네트워크 바이트 순서
    // questions는 {오프셋, qname 문자열} 리스트

    if (questions.empty()) {
        LOG_DEBUG("TCP DNS 응답: 질문이 없어 응답을 보내지 않습니다.");
        return;
    }
    // event->payload_len은 TCP 2바이트 길이 필드를 포함한 길이
    // query_header_and_questions_length는 순수 DNS 메시지 부분의 길이
    if (query_header_and_questions_length <= 0 || query_header_and_questions_length > (event->payload_len - 2)) {
         LOG_ERROR("잘못된 query_header_and_questions_length 값: {} (payload_len: {})", query_header_and_questions_length, event->payload_len);
        return;
    }

    const __u8* original_dns_message_start = event->payload + 2; // 실제 DNS 메시지 시작점

    for(const auto& q_pair : questions) {
        LOG_DEBUG("TCP DNS 쿼리 싱크홀링 (ID: {:#06x}): {}", ntohs(tx_id), q_pair.second);
    }

    // DNS 응답 페이로드를 생성합니다. (UDP와 동일한 로직)
    std::vector<__u8> res_payload;
    res_payload.reserve(DNS_QUERY_MAX_LEN);

    // 원본 쿼리의 헤더와 질문 섹션(2바이트 길이 필드 제외)을 그대로 복사합니다.
    // res_payload.insert(res_payload.end(), original_dns_message_start, original_dns_message_start + query_header_and_questions_length);
    res_payload.resize(query_header_and_questions_length);
    memcpy(res_payload.data(), original_dns_message_start, query_header_and_questions_length);
   
    // 복사된 DNS 헤더를 응답에 맞게 수정합니다.
    dnshdr* res_dnsh = (dnshdr*)res_payload.data();
    res_dnsh->id = tx_id; // 파라미터에서 가져온 tx_id 사용
    res_dnsh->flags = htons(0x8180);
    res_dnsh->ancount = htons(questions.size());
    res_dnsh->nscount = 0;
    res_dnsh->arcount = 0;

    // 각 질문에 대한 답변(Answer) 섹션을 최적화된 방식으로 추가합니다.
    // 모든 답변 레코드를 한 번에 할당하여 메모리 재할당을 방지합니다.
    size_t answer_section_size = questions.size() * sizeof(dns_answer_record);
    size_t current_size = res_payload.size();
    res_payload.resize(current_size + answer_section_size);
    
    // 직접 메모리에 구조체 배치 (재할당 없음)
    dns_answer_record* records = reinterpret_cast<dns_answer_record*>(
        res_payload.data() + current_size);
    
    for (size_t i = 0; i < questions.size(); ++i) {
        records[i] = {
            .name_ptr = {0xc0, static_cast<__u8>(questions[i].first)},  // 압축 포인터
            .type = htons(1),                                           // A 레코드
            .qclass = htons(1),                                         // IN 클래스  
            .ttl = htonl(60),                                           // 60초 TTL
            .rdlength = htons(4),                                       // IPv4 = 4바이트
            .rdata = sinkhole_ip_.s_addr                                // 싱크홀 IP (이미 네트워크 바이트 순서)
        };
    }
    
    // 전체 TCP/IP 응답 패킷을 조립합니다.
    __u16 res_dns_len = res_payload.size();
    __u16 tcp_dns_message_len = res_dns_len + 2; // +2는 TCP DNS 메시지 길이 필드
    __u16 tcp_segment_len = sizeof(tcphdr) + tcp_dns_message_len;
    __u16 res_ip_len = sizeof(iphdr) + tcp_segment_len;
    __u16 l2_header_len = sizeof(struct ethhdr) + (event->vlan_id != 0 ? 4 : 0);
    __u16 total_packet_len = l2_header_len + res_ip_len;

    std::vector<__u8> packet(total_packet_len);
    memset(packet.data(), 0, total_packet_len);

    // L2 헤더 포인터
    struct ethhdr *eth = (struct ethhdr *)packet.data();
    __u8* current_ptr = packet.data() + sizeof(struct ethhdr);

    // 이더넷 헤더 채우기
    memcpy(eth->h_dest, event->smac, ETH_ALEN);
    memcpy(eth->h_source, event->dmac, ETH_ALEN);

    if (event->vlan_id != 0) {
        eth->h_proto = htons(ETH_P_8021Q);
        __u16 vlan_tci = htons(event->vlan_id & 0x0FFF);
        memcpy(current_ptr, &vlan_tci, sizeof(vlan_tci));
        current_ptr += sizeof(vlan_tci);
        __u16 inner_eth_type = htons(ETH_P_IP);
        memcpy(current_ptr, &inner_eth_type, sizeof(inner_eth_type));
        current_ptr += sizeof(inner_eth_type);
    } else {
        eth->h_proto = htons(ETH_P_IP);
    }

    // IP, TCP, DNS 페이로드 포인터 설정
    iphdr* iph = (iphdr*)current_ptr;
    tcphdr* tcph = (tcphdr*)(current_ptr + sizeof(iphdr));
    __u8* dns_len_ptr = current_ptr + sizeof(iphdr) + sizeof(tcphdr);
    __u8* dns_payload_ptr = dns_len_ptr + 2; // +2

    // TCP 페이로드(길이 필드 + DNS 응답)를 패킷 버퍼에 복사합니다.
    __u16 dns_len_be = htons(res_dns_len); // 길이 필드를 네트워크 바이트 순서로 변환
    memcpy(dns_len_ptr, &dns_len_be, 2);
    memcpy(dns_payload_ptr, res_payload.data(), res_dns_len);

    // IP 헤더를 채웁니다.
    iph->version = 4;                  // IPv4
    iph->ihl = 5;                      // 헤더 길이 (5 * 4 = 20바이트)
    iph->tos = 0;                      // Type of Service
    iph->tot_len = htons(res_ip_len);  // 전체 패킷 길이
    iph->id = tx_id;            // ID는 임의의 값으로 설정 (또는 원본 쿼리 기반으로 설정 가능)
    iph->frag_off = htons(0x4000);     // 조각화하지 않음 (Don't Fragment 플래그 설정)
    iph->ttl = 64;                     // Time To Live
    iph->protocol = IPPROTO_TCP;       // 프로토콜은 TCP
    iph->saddr = event->daddr;         // 출발지 IP는 원본 쿼리의 목적지 IP가 됩니다.
    iph->daddr = event->saddr;         // 목적지 IP는 원본 쿼리의 출발지 IP가 됩니다.
    iph->check = 0;                    // 체크섬은 나중에 계산합니다.

    // TCP 헤더를 채웁니다.
    tcph->source = event->dport;       // 출발지 포트는 원본 쿼리의 목적지 포트가 됩니다.
    tcph->dest = event->sport;         // 목적지 포트는 원본 쿼리의 출발지 포트가 됩니다.
    tcph->seq = event->ack_seq;        // 응답의 Sequence Number는 수신한 쿼리의 Acknowledgment Number입니다.
    tcph->ack_seq = htonl(ntohl(event->seq) + event->payload_len); // 응답의 Ack Number는 수신한 Seq + 페이로드 길이입니다.
    tcph->doff = 5;                    // 데이터 오프셋 (5 * 4 = 20바이트 헤더)
    tcph->fin = 1;                     // FIN 플래그: 응답 전송 후 연결 종료를 알립니다.
    tcph->ack = 1;                     // ACK 플래그: 수신한 데이터에 대한 확인 응답입니다.
    tcph->psh = 1;                     // PSH 플래그: 수신측에 데이터를 즉시 상위 계층으로 전달하도록 요청합니다.
    tcph->window = htons(65535);       // TCP 윈도우 크기
    tcph->check = 0;                   // 체크섬은 가상 헤더와 함께 계산합니다.
    tcph->urg_ptr = 0;

    // IP 헤더 체크섬을 계산합니다.
    iph->check = calculate_checksum((unsigned short*)iph, sizeof(iphdr));

    // TCP 체크섬을 계산합니다.
    pseudo_header psh;
    psh.source_address = iph->saddr;
    psh.dest_address = iph->daddr;
    psh.placeholder = 0;
    psh.protocol = IPPROTO_TCP;
    psh.tcp_length = htons(tcp_segment_len); // TCP 헤더 + TCP 데이터(DNS 길이필드 + DNS 메시지)

    int psize = sizeof(pseudo_header) + tcp_segment_len;
    std::vector<__u8> pseudogram(psize);
    memcpy(pseudogram.data(), &psh, sizeof(pseudo_header));
    memcpy(pseudogram.data() + sizeof(pseudo_header), tcph, sizeof(tcphdr));
    memcpy(pseudogram.data() + sizeof(pseudo_header) + sizeof(tcphdr), dns_len_ptr, tcp_dns_message_len);
    
    tcph->check = calculate_checksum((unsigned short*)pseudogram.data(), psize);

    // AF_PACKET 소켓을 통해 L2 프레임을 전송합니다.
    struct sockaddr_ll socket_address;
    memset(&socket_address, 0, sizeof(socket_address));
    socket_address.sll_ifindex = ifindex_;
    socket_address.sll_halen = ETH_ALEN;
    memcpy(socket_address.sll_addr, event->smac, ETH_ALEN);
    socket_address.sll_family = AF_PACKET;

    if (sendto(sock_, packet.data(), total_packet_len, 0, (struct sockaddr*)&socket_address, sizeof(socket_address)) < 0) {
        LOG_ERROR("TCP DNS 응답 전송 실패: {}", strerror(errno));
    }
}
