#pragma once

#include <memory>
#include <string>
#include <boost/asio.hpp>

using namespace boost;

class HttpServer {
public:
    HttpServer(asio::io_context& io_context, uint16_t port, const std::string& bind_ip);
    ~HttpServer();

private:
    void start_accept();
    void handle_accept(std::shared_ptr<asio::ip::tcp::socket> socket, const boost::system::error_code& error);
    void handle_request(std::shared_ptr<asio::ip::tcp::socket> socket);
    void send_block_page_response(std::shared_ptr<asio::ip::tcp::socket> socket, const std::string& host);

    asio::io_context& io_context_;
    asio::ip::tcp::acceptor acceptor_;
    std::string bind_ip_;
};