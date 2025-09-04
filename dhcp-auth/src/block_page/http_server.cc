#include <iostream>
#include <sstream>

#include "logger.h"
#include "block_page/http_server.h"
#include "block_page/block_page.h"

HttpServer::HttpServer(asio::io_context& io_context, uint16_t port, const std::string& bind_ip)
    : io_context_(io_context), 
      acceptor_(io_context, asio::ip::tcp::endpoint(asio::ip::address::from_string(bind_ip), port)),
      bind_ip_(bind_ip) {
    
    LOG_DEBUG("HTTP 서버 시작: {}:{}", bind_ip, port);
    start_accept();
}

HttpServer::~HttpServer() {
    if (acceptor_.is_open()) {
        acceptor_.close();
    }
}

void HttpServer::start_accept() {
    auto socket = std::make_shared<asio::ip::tcp::socket>(io_context_);
    
    acceptor_.async_accept(*socket,
        [this, socket](const boost::system::error_code& error) {
            handle_accept(socket, error);
        });
}

void HttpServer::handle_accept(std::shared_ptr<asio::ip::tcp::socket> socket, const boost::system::error_code& error) {
    if (!error) {
        LOG_DEBUG("새로운 HTTP 연결 수락");
        handle_request(socket);
    } else {
        LOG_ERROR("HTTP 연결 수락 실패: {}", error.message());
    }
    
    // 다음 연결을 위해 다시 accept 시작
    start_accept();
}

void HttpServer::handle_request(std::shared_ptr<asio::ip::tcp::socket> socket) {
    auto buffer = std::make_shared<asio::streambuf>();
    
    asio::async_read_until(*socket, *buffer, "\r\n\r\n",
        [this, socket, buffer](const boost::system::error_code& error, std::size_t) {
            if (!error) {
                std::istream request_stream(buffer.get());
                std::string request_line;
                std::getline(request_stream, request_line);
                
                // HTTP 요청 파싱
                std::istringstream iss(request_line);
                std::string method, path, version;
                iss >> method >> path >> version;
                
                // Host 헤더 찾기
                std::string header_line;
                std::string host;
                while (std::getline(request_stream, header_line) && header_line != "\r") {
                    if (header_line.substr(0, 5) == "Host:") {
                        host = header_line.substr(6);
                        // \r 제거
                        if (!host.empty() && host.back() == '\r') {
                            host.pop_back();
                        }
                        break;
                    }
                }
                
                // Host가 없으면 기본값 사용
                if (host.empty()) {
                    host = bind_ip_;
                }
                
                // 포트 번호 제거 (있다면)
                size_t colon_pos = host.find(':');
                if (colon_pos != std::string::npos) {
                    host = host.substr(0, colon_pos);
                }
                
                LOG_DEBUG("HTTP 요청: {} {} from {}", method, path, host);
                // send_redirect_response(socket, host, path);
                send_block_page_response(socket, host);
            } else {
                LOG_ERROR("HTTP 요청 읽기 실패: {}", error.message());
                socket->close();
            }
        });
}

// send_redirect_response 대신 send_block_page_response
void HttpServer::send_block_page_response(std::shared_ptr<asio::ip::tcp::socket> socket, const std::string& host) {
    std::string body = block_page_html;
    
    // 도메인 정보 삽입
    const std::string insertion_tag = "</h1>";
    size_t pos = body.find(insertion_tag);
    if (pos != std::string::npos) {
        std::string domain_info = "\n    <p>요청 도메인: <strong>" + host + "</strong></p>";
        body.insert(pos + insertion_tag.length(), domain_info);
    }

    std::ostringstream response;
    response << "HTTP/1.1 200 OK\r\n";
    response << "Content-Type: text/html; charset=utf-8\r\n";
    response << "Content-Length: " << body.length() << "\r\n";
    response << "Connection: close\r\n\r\n";
    response << body;
    
    std::string response_str = response.str();
    
    // 응답 전송
    asio::async_write(*socket, asio::buffer(response_str),
    [socket](const boost::system::error_code& error, std::size_t) {
        if (!error) {
            LOG_DEBUG("HTTP 차단 페이지 응답 전송 완료");
        } else {
            LOG_ERROR("HTTP 차단 페이지 응답 전송 실패: {}", error.message());
        }
        socket->close();
    });
}
