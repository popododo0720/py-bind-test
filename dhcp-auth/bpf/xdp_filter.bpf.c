// SPDX-License-Identifier: GPL-2.0
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
#include "common.h"

/**
 * @brief BPF 프로그램과 사용자 공간 애플리케이션 간의 데이터 전송을 위한 단일 링버퍼 맵.
 * libbpf는 내부적으로 per-CPU 버퍼를 사용하여 높은 확장성을 제공하므로,
 * 단일 링버퍼 맵으로도 멀티코어 환경에서 효율적으로 동작합니다.
 */
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 16 * 1024 * 1024); // 링버퍼 크기 - 16MB
} rb SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 16 * 1024 * 1024); // 링버퍼 크기 - 16MB
} rb_http SEC(".maps");

/**
 * @brief 제로 다운타임(zero-downtime) 화이트리스트 업데이트를 위한 이중 버퍼링 맵 A.
 * 사용자 공간에서 이 맵이 비활성 상태일 때 새로운 화이트리스트 정보로 업데이트합니다.
 * Key: IP 주소 (__u32), Value: 존재 여부 (1)
 */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);       // 해시 테이블 타입
    __uint(max_entries, 102400);           // 최대 102,400개의 항목 저장 가능
    __type(key, __u32);                    // IP 주소를 키로 사용
    __type(value, __u32);                  // 값 (단순 존재 여부 확인용)
} whitelist_map_a SEC(".maps");

/**
 * @brief 이중 버퍼링을 위한 화이트리스트 맵 B.
 * 맵 A가 활성 상태일 때, 이 맵이 업데이트됩니다.
 */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 102400);
    __type(key, __u32);
    __type(value, __u32);
} whitelist_map_b SEC(".maps");

/**
 * @brief 현재 어떤 화이트리스트 맵이 활성 상태인지를 저장하는 '포인터 맵'.
 * Key: 0, Value: 활성 맵의 인덱스 (0이면 whitelist_map_a, 1이면 whitelist_map_b).
 * 사용자 공간에서 이 맵의 값을 바꾸는 것만으로 다운타임 없이 활성 맵을 원자적으로 전환할 수 있습니다.
 */
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);      // 단일 항목을 저장하므로 배열 타입 사용
    __uint(max_entries, 1);                // 단 하나의 항목만 가짐
    __type(key, __u32);                    // 키 (항상 0)
    __type(value, __u32);                  // 값 (활성 맵 인덱스)
} active_map_info SEC(".maps");

/**
 * @brief XDP 프로그램의 메인 진입점.
 * 네트워크 인터페이스에 들어오는 모든 패킷에 대해 실행됩니다.
 * @param ctx XDP 컨텍스트, 패킷 데이터에 대한 포인터를 포함합니다.
 * @return XDP 액션 (XDP_PASS, XDP_DROP 등).
 */
struct transport_info {
    __u16 sport;
    __u16 dport;
    __u32 seq;
    __u32 ack_seq;
    void *payload_start;
    __u16 payload_len;
};

static __always_inline int extract_udp_dns_info(struct udphdr *udph, void *data_end, struct transport_info *info) {
    if ((void *)udph + sizeof(*udph) > data_end) {
        return -1;
    }
    
    info->sport = udph->source;
    info->dport = udph->dest;
    info->seq = 0;
    info->ack_seq = 0;
    info->payload_start = (void *)udph + sizeof(*udph);
    
    __u16 udp_total_len = bpf_ntohs(udph->len);
    if (udp_total_len <= sizeof(*udph)) {
        return -1;
    }
    info->payload_len = udp_total_len - sizeof(*udph);
    
    return 0;
}

static __always_inline int extract_tcp_dns_info(struct tcphdr *tcph, struct iphdr *iph, void *data_end, struct transport_info *info) {
    if ((void *)tcph + sizeof(*tcph) > data_end) {
        return -1;
    }
    
    __u32 tcp_header_len = tcph->doff * 4;
    if (tcp_header_len < sizeof(struct tcphdr) || (void *)tcph + tcp_header_len > data_end) {
        return -1;
    }
    
    info->sport = tcph->source;
    info->dport = tcph->dest;
    info->seq = tcph->seq;
    info->ack_seq = tcph->ack_seq;
    info->payload_start = (void *)tcph + tcp_header_len;
    
    __u16 ip_total_len = bpf_ntohs(iph->tot_len);
    __u32 ip_header_len = iph->ihl * 4;
    info->payload_len = ip_total_len - ip_header_len - tcp_header_len;
    
    if (info->payload_len <= 2) { // DNS length field 최소 2바이트
        return -1;
    }
    
    return 0;
}

static __always_inline int process_dns_packet(struct xdp_md *ctx, struct ethhdr *eth, struct iphdr *iph, 
                                              struct transport_info *info, __u16 vlan_id, __u16 h_proto) {
    void *data_end = (void *)(long)ctx->data_end;
    
    // 링버퍼 이벤트 예약
    struct dns_event *event = bpf_ringbuf_reserve(&rb, sizeof(*event), 0);
    if (!event) {
        return XDP_DROP;
    }
    
    // L2 정보
    __builtin_memcpy(event->dmac, eth->h_dest, sizeof(event->dmac));
    __builtin_memcpy(event->smac, eth->h_source, sizeof(event->smac));
    event->vlan_id = vlan_id;
    event->h_proto = h_proto;
    
    // L3 정보
    event->ttl = iph->ttl;
    event->protocol = iph->protocol;
    event->saddr = iph->saddr;
    event->daddr = iph->daddr;
    
    // L4 정보
    event->sport = info->sport;
    event->dport = info->dport;
    event->seq = info->seq;
    event->ack_seq = info->ack_seq;
    
    // 페이로드 처리
    if (info->payload_start >= data_end) {
        bpf_ringbuf_discard(event, 0);
        return XDP_DROP;
    }
    
    __u16 read_len = info->payload_len;
    if (read_len > DNS_QUERY_MAX_LEN) {
        read_len = DNS_QUERY_MAX_LEN;
    }
    
    event->payload_len = read_len;
    if (bpf_probe_read_kernel(&event->payload, read_len, info->payload_start) != 0) {
        bpf_ringbuf_discard(event, 0);
        return XDP_DROP;
    }
    
    // 화이트리스트 체크
    __u32 key = 0;
    __u32 *active_map_idx = bpf_map_lookup_elem(&active_map_info, &key);
    if (!active_map_idx) {
        event->action = ACTION_DROP;
        bpf_ringbuf_submit(event, 0);
        return XDP_DROP;
    }
    
    void *whitelist_map = (*active_map_idx == 0) ? (void *)&whitelist_map_a : (void *)&whitelist_map_b;
    if (bpf_map_lookup_elem(whitelist_map, &iph->daddr)) {
        event->action = ACTION_PASS;
        bpf_ringbuf_submit(event, 0);
        return XDP_DROP;
    }
    
    event->action = ACTION_DROP;
    bpf_ringbuf_submit(event, 0);
    return XDP_DROP;
}

static __always_inline int extract_tcp_http_info(struct tcphdr *tcph, struct iphdr *iph, void *data_end, struct transport_info *info) {
    if ((void *)tcph + sizeof(*tcph) > data_end) {
        return -1;
    }
    
    __u32 tcp_header_len = tcph->doff * 4;
    if (tcp_header_len < sizeof(struct tcphdr) || (void *)tcph + tcp_header_len > data_end) {
        return -1;
    }
    
    info->sport = tcph->source;
    info->dport = tcph->dest;
    info->seq = tcph->seq;
    info->ack_seq = tcph->ack_seq;
    info->payload_start = (void *)tcph + tcp_header_len;
    
    __u16 ip_total_len = bpf_ntohs(iph->tot_len);
    __u32 ip_header_len = iph->ihl * 4;
    info->payload_len = ip_total_len - ip_header_len - tcp_header_len;
    
    // HTTP/HTTPS는 페이로드가 없어도 헤더 정보만으로도 처리 가능
    if (info->payload_len < 0) {
        return -1;
    }
    
    return 0;
}

static __always_inline int is_http_request(void *payload_start, void *data_end, __u16 payload_len) {
    if (payload_len < 4) return 0; // 최소 "GET " 길이

    __u8 method[8] = {0};
    // 안전하게 첫 8바이트 읽기
    if (bpf_probe_read_kernel(method, 8, payload_start) != 0) {
        return 0;
    }

    // GET, POST, PUT, DELETE, HEAD, OPTIONS, PATCH 확인
    if ((method[0] == 'G' && method[1] == 'E' && method[2] == 'T' && method[3] == ' ') ||
        (method[0] == 'P' && method[1] == 'O' && method[2] == 'S' && method[3] == 'T' && method[4] == ' ') ||
        (method[0] == 'P' && method[1] == 'U' && method[2] == 'T' && method[3] == ' ') ||
        (method[0] == 'D' && method[1] == 'E' && method[2] == 'L' && method[3] == 'E' && method[4] == 'T' && method[5] == 'E' && method[6] == ' ') ||
        (method[0] == 'H' && method[1] == 'E' && method[2] == 'A' && method[3] == 'D' && method[4] == ' ') ||
        (method[0] == 'O' && method[1] == 'P' && method[2] == 'T' && method[3] == 'I' && method[4] == 'O' && method[5] == 'N' && method[6] == 'S' && method[7] == ' ') ||
        (method[0] == 'P' && method[1] == 'A' && method[2] == 'T' && method[3] == 'C' && method[4] == 'H' && method[5] == ' ')) {
        return 1;
    }
    return 0;
}

static __always_inline int process_http_packet(struct xdp_md *ctx, struct ethhdr *eth, struct iphdr *iph, 
                                              struct transport_info *info, __u16 vlan_id, __u16 h_proto) {
    void *data_end = (void *)(long)ctx->data_end;
    
    // 페이로드가 없거나 유효하지 않으면 그냥 통과
    if (info->payload_len == 0 || info->payload_start >= data_end) {
        return XDP_DROP;
    }

    __u8 first_byte = 0;
    // 첫 바이트를 안전하게 읽음
    if (bpf_probe_read_kernel(&first_byte, 1, info->payload_start) != 0) {
        return XDP_DROP; // 읽기 실패 시 통과
    }

    // TLS ClientHello 메시지 확인
    if (first_byte == 0x16) { // TLS Handshake Record Type
        // TLS Record Header (5 bytes) + Handshake Header (4 bytes) = 최소 9바이트 필요
        if (info->payload_len >= 9) {
            __u8 handshake_type = 0;
            // Handshake Type (payload_start + 5번째 바이트)를 안전하게 읽음
            if (bpf_probe_read_kernel(&handshake_type, 1, info->payload_start + 5) == 0) {
                if (handshake_type == 0x01) { // ClientHello Handshake Type
                    // ClientHello 메시지이므로 사용자 공간으로 전달
                    struct http_event *event = bpf_ringbuf_reserve(&rb_http, sizeof(*event), 0);
                    if (!event) {
                        return XDP_DROP; // 링버퍼 예약 실패 시 드롭
                    }

                    // L2, L3, L4 정보 채우기
                    __builtin_memcpy(event->dmac, eth->h_dest, sizeof(event->dmac));
                    __builtin_memcpy(event->smac, eth->h_source, sizeof(event->smac));
                    event->vlan_id = vlan_id;
                    event->h_proto = h_proto;
                    event->ttl = iph->ttl;
                    event->protocol = iph->protocol;
                    event->saddr = iph->saddr;
                    event->daddr = iph->daddr;
                    event->sport = info->sport;
                    event->dport = info->dport;
                    event->seq = info->seq;
                    event->ack_seq = info->ack_seq;
                    event->window = 0;
                    event->tcp_options_len = 0;

                    event->is_tls = 1; // TLS ClientHello로 마크

                    // 페이로드 복사
                    event->original_payload_len = info->payload_len; // 원본 페이로드 길이 저장
                    __u16 read_len = info->payload_len;
                    if (read_len > sizeof(event->payload)) {
                        read_len = sizeof(event->payload);
                    }
                    event->payload_len = read_len;
                    if (bpf_probe_read_kernel(&event->payload, read_len, info->payload_start) != 0) {
                        bpf_ringbuf_discard(event, 0);
                        return XDP_DROP;
                    }
                    bpf_ringbuf_submit(event, 0);
                    return XDP_DROP; // 패킷 통과
                }
            }
        }
        // TLS 레코드이지만 ClientHello가 아니거나, 핸드셰이크 타입 읽기 실패 시 통과 (사용자 공간으로 보내지 않음)
        return XDP_DROP;
    // } else if (first_byte >= 'A' && first_byte <= 'Z') { // HTTP 메소드 (GET, POST 등)
    } else if (is_http_request(info->payload_start, data_end, info->payload_len)) {
        // HTTP 패킷이므로 사용자 공간으로 전달
        struct http_event *event = bpf_ringbuf_reserve(&rb_http, sizeof(*event), 0);
        if (!event) {
            return XDP_DROP;
        }

        // L2, L3, L4 정보 채우기
        __builtin_memcpy(event->dmac, eth->h_dest, sizeof(event->dmac));
        __builtin_memcpy(event->smac, eth->h_source, sizeof(event->smac));
        event->vlan_id = vlan_id;
        event->h_proto = h_proto;
        event->ttl = iph->ttl;
        event->protocol = iph->protocol;
        event->saddr = iph->saddr;
        event->daddr = iph->daddr;
        event->sport = info->sport;
        event->dport = info->dport;
        event->seq = info->seq;
        event->ack_seq = info->ack_seq;
        event->window = 0;
        event->tcp_options_len = 0;

        event->is_tls = 0; // HTTP로 마크

        // 페이로드 복사
        event->original_payload_len = info->payload_len; // 원본 페이로드 길이 저장
        __u16 read_len = info->payload_len;
        if (read_len > sizeof(event->payload)) {
            read_len = sizeof(event->payload);
        }
        event->payload_len = read_len;
        if (bpf_probe_read_kernel(&event->payload, read_len, info->payload_start) != 0) {
            bpf_ringbuf_discard(event, 0);
            return XDP_DROP;
        }
        bpf_ringbuf_submit(event, 0);
        return XDP_DROP; // 패킷 통과
    }
    // HTTP 또는 ClientHello가 아닌 경우, 링버퍼로 보내지 않고 통과
    return XDP_DROP;
}

SEC("xdp")
int xdp_filter(struct xdp_md *ctx) {
    void *data_end = (void *)(long)ctx->data_end;
    void *data = (void *)(long)ctx->data;

    // 1. 이더넷 헤더 파싱
    struct ethhdr *eth = data;
    __u16 h_proto = eth->h_proto;
    void *ip_data = (void *)eth + sizeof(*eth);
    if (ip_data > data_end) {
        return XDP_DROP;
    }

    __u16 vlan_id = 0;

    // 2. VLAN 태그 확인 (802.1Q)
    if (h_proto == bpf_htons(0x8100)) { /* ETH_P_8021Q */
        struct vlan_hdr *vlan_h = ip_data;
        ip_data += sizeof(*vlan_h);
        if (ip_data > data_end) {
            return XDP_DROP;
        }
        vlan_id = bpf_ntohs(vlan_h->h_vlan_TCI) & 0x0FFF;
        h_proto = vlan_h->h_vlan_encapsulated_proto;
    }

    // 3. IP 프로토콜 확인 (IPv4 아니면 DROP)
    if (h_proto != bpf_htons(0x0800)) { /* ETH_P_IP */
        return XDP_DROP;
    }

    // 4. IP 헤더 파싱: 유효하지 않으면 DROP
    struct iphdr *iph = ip_data;
    if ((void *)iph + sizeof(*iph) > data_end) {
        return XDP_DROP;
    }

    // 4. TCP/UDP 프로토콜이 아니면 DROP
    if (iph->protocol != IPPROTO_UDP && iph->protocol != IPPROTO_TCP) {
        return XDP_DROP;
    }

    // 5. L4 파싱 
    void *transport_header = (void *)iph + (iph->ihl * 4);
    struct transport_info info;
    int result;
    
    if (iph->protocol == IPPROTO_UDP) { // UDP
        struct udphdr *udph = transport_header;
        if ((void *)udph + sizeof(*udph) > data_end) {
            return XDP_DROP;
        }
        if (udph->dest == bpf_htons(53)) { // DNS
            result = extract_udp_dns_info(udph, data_end, &info);
            if (result != 0) {
                return XDP_DROP;
            }
            return process_dns_packet(ctx, eth, iph, &info, vlan_id, h_proto);
        }
        return XDP_DROP;
    } else if (iph->protocol == IPPROTO_TCP){ // TCP
        struct tcphdr *tcph = transport_header;
        if ((void *)tcph + sizeof(*tcph) > data_end) {
            return XDP_DROP;
        }
        if (tcph->dest == bpf_htons(53)) {
            result = extract_tcp_dns_info(tcph, iph, data_end, &info);
            if (result != 0) {
                return XDP_DROP;
            }
            return process_dns_packet(ctx, eth, iph, &info, vlan_id, h_proto);
        } else if (tcph->dest == bpf_htons(80) || tcph->dest == bpf_htons(443)) {
            result = extract_tcp_http_info(tcph, iph, data_end, &info);
            if (result != 0) {
                return XDP_DROP;
            }
            return process_http_packet(ctx, eth, iph, &info, vlan_id, h_proto);
        }
        return XDP_DROP;
    } else {
        return XDP_DROP;
    }
    return XDP_DROP;
}

char _license[] SEC("license") = "GPL";
