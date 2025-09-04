#pragma once

#include <memory>
#include <string>
#include <thread>
#include <vector>
#include <atomic>

#include <boost/asio/io_context.hpp>

#include "block_page/server.h"
#include "block_page/http_server.h"

class server;
class HttpServer;

class BlockPageResponder {
public:
    BlockPageResponder(const std::string& bind_ip, uint16_t http_port = 80, uint16_t https_port = 443);
    ~BlockPageResponder();

    bool start();
    void stop();

private:
    std::string bind_ip_;
    uint16_t http_port_;
    uint16_t https_port_;

    std::unique_ptr<asio::io_context> io_context_;
    std::unique_ptr<server> https_server_;
    std::unique_ptr<HttpServer> http_server_;
    std::thread io_thread_;
    std::atomic<bool> running_;
};

