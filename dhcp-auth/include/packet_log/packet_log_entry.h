#pragma once
#include <string>

struct PacketLogEntry {
    std::string src_addr;
    int src_port;
    std::string dst_addr;
    int dst_port;
    int engine_mode;
    int is_rejected;
    std::string query;
    std::string timestamp;
};

struct HttpPacketLogEntry {
    std::string timestamp;
    std::string src_addr;
    int src_port;
    std::string dst_addr;
    int dst_port;
    int is_tls;
    int engine_mode;
    int is_rejected;
    std::string host;
    std::string url;
}; 