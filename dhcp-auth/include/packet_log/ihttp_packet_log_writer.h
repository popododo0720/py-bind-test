#pragma once
#include <vector>
#include "packet_log_entry.h"

class IHttpPacketLogWriter {
public:
    virtual ~IHttpPacketLogWriter() = default;
    virtual void add_http_packet_log(HttpPacketLogEntry* entry) = 0;
    virtual void flush_http_packet_logs() = 0;
};