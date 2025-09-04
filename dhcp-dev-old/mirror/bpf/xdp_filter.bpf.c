#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

// Constants for BPF
#define ETH_ALEN 6
#define ETH_P_IP 0x0800
#define IPPROTO_TCP 6
#define IPPROTO_UDP 17

// Network packet data structure for ring buffer (duplicated from common.h for BPF)
struct packet_data {
    __u32 src_ip;
    __u32 dst_ip;
    __u16 src_port;
    __u16 dst_port;
    __u8 protocol;  // TCP=6, UDP=17
    __u16 packet_len;
    __u8 eth_src[ETH_ALEN];
    __u8 eth_dst[ETH_ALEN];
};

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 16 * 1024 * 1024); // 링버퍼 크기 - 16MB
} rb SEC(".maps");

SEC("xdp")
int xdp_filter(struct xdp_md *ctx) {
    void *data_end = (void *)(long)ctx->data_end;
    void *data = (void *)(long)ctx->data;

    // 1. 이더넷 헤더 검사
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return XDP_PASS;

    // 2. IP 헤더 검사 (IPv4만 처리)
    if (bpf_ntohs(eth->h_proto) != ETH_P_IP)
        return XDP_PASS;

    struct iphdr *ip = (void *)(eth + 1);
    if ((void *)(ip + 1) > data_end)
        return XDP_PASS;

    // 3. 패킷 데이터 준비
    struct packet_data *pkt_data = bpf_ringbuf_reserve(&rb, sizeof(struct packet_data), 0);
    if (!pkt_data)
        return XDP_PASS;

    // 4. 기본 IP 정보 저장
    pkt_data->src_ip = ip->saddr;
    pkt_data->dst_ip = ip->daddr;
    pkt_data->protocol = ip->protocol;
    pkt_data->packet_len = bpf_ntohs(ip->tot_len);

    // 5. MAC 주소 저장
    __builtin_memcpy(pkt_data->eth_src, eth->h_source, ETH_ALEN);
    __builtin_memcpy(pkt_data->eth_dst, eth->h_dest, ETH_ALEN);

    // 6. 포트 정보 및 필터링 (DNS/HTTP/HTTPS만)
    pkt_data->src_port = 0;
    pkt_data->dst_port = 0;
    __u16 src_port = 0, dst_port = 0;
    bool is_target_traffic = false;
    
    if (ip->protocol == IPPROTO_TCP) {
        struct tcphdr *tcp = (void *)ip + (ip->ihl * 4);
        if ((void *)(tcp + 1) <= data_end) {
            src_port = bpf_ntohs(tcp->source);
            dst_port = bpf_ntohs(tcp->dest);
            pkt_data->src_port = src_port;
            pkt_data->dst_port = dst_port;
            
            // HTTP (80), HTTPS (443), DNS (53) 확인
            if (src_port == 80 || dst_port == 80 ||    // HTTP
                src_port == 443 || dst_port == 443 ||  // HTTPS
                src_port == 53 || dst_port == 53) {    // DNS over TCP
                is_target_traffic = true;
            }
        }
    } else if (ip->protocol == IPPROTO_UDP) {
        struct udphdr *udp = (void *)ip + (ip->ihl * 4);
        if ((void *)(udp + 1) <= data_end) {
            src_port = bpf_ntohs(udp->source);
            dst_port = bpf_ntohs(udp->dest);
            pkt_data->src_port = src_port;
            pkt_data->dst_port = dst_port;
            
            // DNS (53) 확인
            if (src_port == 53 || dst_port == 53) {
                is_target_traffic = true;
            }
        }
    }

    // 7. 대상 트래픽만 링버퍼에 전송
    if (is_target_traffic) {
        bpf_ringbuf_submit(pkt_data, 0);
    } else {
        bpf_ringbuf_discard(pkt_data, 0);
    }

    return XDP_PASS;
}

char _license[] SEC("license") = "GPL";
