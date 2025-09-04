#ifndef COMMON_H
#define COMMON_H

#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/udp.h>
#include <linux/tcp.h>

// Network packet data structure for ring buffer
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

#endif // COMMON_H