#pragma once

#include "common.h"
#include <string>
#include <netinet/in.h>

// HTTP 파싱 구조체
struct ParsedHttpInfo {
    std::string method;
    std::string uri;
    std::string host;
    std::string sni_host; // For TLS SNI
    bool valid;
};
/**
 * @brief HTTP/HTTPS 싱크홀 응답을 생성하고 전송하는 역할을 담당하는 클래스.
 * BPF 프로그램으로부터 받은 HTTP 이벤트 정보를 바탕으로 TCP HTTP 차단 응답 패킷을 만들어 전송합니다.
 */
class HttpSinkholeResponder {
public:
    /**
     * @brief HttpSinkholeResponder 생성자.
     * @param interface_name 네트워크 인터페이스 이름 (e.g., "eth0").
     */
    HttpSinkholeResponder(const std::string& interface_name);

    /**
     * @brief HttpSinkholeResponder 소멸자.
     * 생성된 raw 소켓을 닫습니다.
     */
    ~HttpSinkholeResponder();

    /**
     * @brief HTTP 요청에 대한 403 차단 응답을 전송합니다.
     * @param event BPF 프로그램에서 전달된 HTTP 이벤트 정보.
     * @param http_info 파싱된 HTTP 요청 정보.
     */
    void send_http_block_response(const struct http_event* event, const ParsedHttpInfo& http_info);

    /**
     * @brief HTTPS 요청에 대한 TCP RST 패킷을 전송합니다.
     * @param event BPF 프로그램에서 전달된 HTTP 이벤트 정보.
     */
    void send_https_rst_response(const struct http_event* event);

private:
    int sock_; ///< 패킷 전송을 위한 Raw 소켓.
    int ifindex_; ///< 네트워크 인터페이스 인덱스.

    /**
     * @brief IP/TCP 헤더를 위한 체크섬을 계산합니다.
     * @param ptr 체크섬을 계산할 데이터의 포인터.
     * @param nbytes 데이터의 바이트 길이.
     * @return unsigned short 계산된 체크섬
     */
    unsigned short calculate_checksum(unsigned short *ptr, int nbytes);

    /**
     * @brief TCP 체크섬을 계산합니다.
     * @param src_addr 소스 IP 주소
     * @param dest_addr 목적지 IP 주소  
     * @param tcp_header TCP 헤더 포인터
     * @param tcp_len TCP 전체 길이
     * @return unsigned short 계산된 TCP 체크섬
     */
    unsigned short calculate_tcp_checksum(struct in_addr src_addr, struct in_addr dest_addr, 
                                        struct tcphdr* tcp_header, int tcp_len);
};