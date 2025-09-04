#pragma once

#include <memory>

#include <boost/asio.hpp>
#include <boost/asio/ssl.hpp>

namespace asio = boost::asio;
using asio::ip::tcp;

class session : public std::enable_shared_from_this<session> {
public:
    session(tcp::socket socket, asio::ssl::context& ctx);

    void start();

private:
    void do_write();

    asio::ssl::stream<tcp::socket> stream_;
    std::string hostname_;
    std::string response_; // 응답 데이터를 저장할 멤버 변수
};


