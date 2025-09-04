#ifndef COMMON_H
#define COMMON_H

#ifdef __BPF_TARGET__
#include "vmlinux.h"
#else
#include <linux/types.h> 
#endif

// 일반적인 이더넷 MTU 크기에 맞춰 전체 L4 페이로드를 담을 수 있도록 버퍼 크기를 늘림
#define DNS_QUERY_MAX_LEN 1500

// DNS 헤더 구조체
struct dnshdr {
    __u16 id;      // 트랜잭션 ID
    __u16 flags;   // 플래그
    __u16 qdcount; // 질문 수
    __u16 ancount; // 응답 수
    __u16 nscount; // 인증 레코드 수
    __u16 arcount; // 추가 레코드 수
};

enum action_t {
    ACTION_PASS,  // 허용
    ACTION_DROP,  // 차단
};

// DNS 이벤트 정보를 담을 구조체
struct dns_event {
    // L2 정보
    __u8 dmac[6];    // 목적지 MAC 주소
    __u8 smac[6];    // 출발지 MAC 주소
    __u16 vlan_id;   // VLAN ID (없으면 0)
    __u16 h_proto;   // 이더넷 타입 (예: IPv4의 경우 0x0800)

    // L3 정보
    __u8  ttl;       // 생존 시간 (TTL)
    __u8  protocol;  // 프로토콜 (TCP/UDP)
    __u32 saddr;     // 출발지 IP 주소
    __u32 daddr;     // 목적지 IP 주소

    // L4 정보
    __u16 sport;     // 출발지 포트
    __u16 dport;     // 목적지 포트
    __u32 seq;       // 시퀀스 번호
    __u32 ack_seq;   // 확인 응답 번호
    __u16 window;    // 윈도우 크기
    __u8  tcp_options_len; // TCP 옵션 길이
    __u8  tcp_options[40]; // TCP 옵션 데이터 (최대 40바이트)

    // L4 페이로드 (예: DNS)
    __u16 payload_len; // 아래 페이로드 데이터의 길이
    __u8  payload[DNS_QUERY_MAX_LEN]; // L4 페이로드 데이터

    // 메타 정보
    enum action_t action; // 처리 결과
} __attribute__((packed));

struct http_event {
    // L2 정보
    __u8 dmac[6];    // 목적지 MAC 주소
    __u8 smac[6];    // 출발지 MAC 주소
    __u16 vlan_id;   // VLAN ID (없으면 0)
    __u16 h_proto;   // 이더넷 타입 (예: IPv4의 경우 0x0800)

    // L3 정보
    __u8  ttl;       // 생존 시간 (TTL)
    __u8  protocol;  // 프로토콜 (TCP/UDP)
    __u32 saddr;     // 출발지 IP 주소
    __u32 daddr;     // 목적지 IP 주소

    // L4 정보
    __u16 sport;     // 출발지 포트
    __u16 dport;     // 목적지 포트
    __u32 seq;       // 시퀀스 번호
    __u32 ack_seq;   // 확인 응답 번호
    __u16 window;    // 윈도우 크기
    __u8  tcp_options_len; // TCP 옵션 길이
    __u8  tcp_options[40]; // TCP 옵션 데이터 (최대 40바이트)

    // HTTP/HTTPS 구분
    __u8  is_tls;            // 1: HTTPS(TLS), 0: HTTP

    // L4 페이로드 (HTTP)
    __u16 original_payload_len; // L4 페이로드의 실제 길이 (캡핑 전)
    __u16 payload_len; // 아래 페이로드 데이터의 길이 (캡핑 후)
    __u8  payload[1500]; // L4 페이로드 데이터
} __attribute__((packed));



#endif /* COMMON_H */
