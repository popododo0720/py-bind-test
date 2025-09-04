#pragma once
#include <vector>
#include "packet_log_entry.h"

class IPacketLogWriter {
public:
    virtual ~IPacketLogWriter() = default;
    virtual void add_packet_log(PacketLogEntry* entry) = 0;
    virtual void flush_packet_logs() = 0;
}; 