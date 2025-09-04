#pragma once

#include "common.h"
#include <string>
#include <netinet/in.h>
#include <vector>

/**
 * @brief DNS 싱크홀 응답을 생성하고 전송하는 역할을 담당하는 클래스.
 * BPF 프로그램으로부터 받은 DNS 이벤트 정보를 바탕으로 TCP/UDP DNS 응답 패킷을 만들어 전송합니다.
 */
class DnsSinkholeResponder {
public:
    /**
     * @brief DnsSinkholeResponder 생성자.
     * @param interface_name 네트워크 인터페이스 이름 (e.g., "eth0").
     * @param sinkhole_ip_str 싱크홀 IP 주소 문자열.
     */
    DnsSinkholeResponder(const std::string& interface_name, const std::string& sinkhole_ip_str);

    /**
     * @brief DnsSinkholeResponder 소멸자.
     * 생성된 raw 소켓을 닫습니다.
     */
    ~DnsSinkholeResponder();

    /**
     * @brief TCP DNS 쿼리에 대한 싱크홀 응답을 전송합니다.
     * @param event BPF 프로그램에서 전달된 DNS 이벤트 정보.
     */
    // void send_tcp_dns_response(const struct dns_event* event);
    void send_tcp_dns_response(const struct dns_event* event, __u16 tx_id, const std::vector<std::pair<int, std::string>>& questions, int query_header_and_questions_length);

    /**
     * @brief UDP DNS 쿼리에 대한 싱크홀 응답을 전송합니다.
     * @param event BPF 프로그램에서 전달된 DNS 이벤트 정보.
     */
    //void send_udp_dns_response(const struct dns_event* event);
    void send_udp_dns_response(const struct dns_event* event, __u16 tx_id, const std::vector<std::pair<int, std::string>>& questions, int query_header_and_questions_length);
    
    /**
     * @brief DNS 페이로드에서 쿼리 이름(QNAME)을 파싱합니다.
     * @param buffer DNS 전체 페이로드 버퍼
     * @param offset 현재 파싱 위치에 대한 오프셋 포인터
     * @param buffer_len 버퍼의 전체 길이
     * @return std::string 파싱된 QNAME. 파싱 실패 시 빈 문자열 반환
     */
    std::string parse_qname(const unsigned char* buffer, int* offset, int buffer_len);

private:
    int sock_; ///< 패킷 전송을 위한 Raw 소켓.
    struct in_addr sinkhole_ip_; ///< 악성 DNS 쿼리가 리디렉션될 싱크홀 IP 주소.
    int ifindex_; ///< 네트워크 인터페이스 인덱스.


    /**
     * @brief IP/TCP/UDP 헤더를 위한 체크섬을 계산합니다.
     * @param ptr 체크섬을 계산할 데이터의 포인터.
     * @param nbytes 데이터의 바이트 길이.
     * @return unsigned short 계산된 체크섬
     */
    unsigned short calculate_checksum(unsigned short *ptr, int nbytes);
};
