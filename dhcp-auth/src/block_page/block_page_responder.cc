#include <sstream>
#include <thread>

#include <boost/asio/streambuf.hpp>
#include <boost/asio/ts/buffer.hpp>
#include <boost/asio/ts/internet.hpp>

#include "logger.h"
#include "block_page/block_page_responder.h"
#include "block_page/server.h"

BlockPageResponder::BlockPageResponder(const std::string& bind_ip, uint16_t http_port, uint16_t https_port)
    : bind_ip_(bind_ip), http_port_(http_port), https_port_(https_port), running_(false) {
}

BlockPageResponder::~BlockPageResponder() {
    stop();
}

bool BlockPageResponder::start() {
    try {
        io_context_ = std::make_unique<asio::io_context>();
        // https 서버 (443)
        https_server_ = std::make_unique<server>(*io_context_, https_port_, bind_ip_);

        // HTTP 리다이렉트 서버 (80) - HTTPS로 리다이렉트만 수행
        http_server_ = std::make_unique<HttpServer>(*io_context_, http_port_, bind_ip_);

        // io_context를 별도의 스레드에서 실행
        io_thread_ = std::thread([this]() {
            LOG_DEBUG("BlockPageResponder io_context thread 시작");
            try {
                io_context_->run();
            } catch (const std::exception& e) {
                LOG_ERROR("BlockPageResponder io_context thread 생성 오류: {}", e.what());
            }
            LOG_DEBUG("BlockPageResponder io_context 스레드 실행 완료");
        });

        running_ = true;
        LOG_INFO("HTTP 리다이렉트 서버 시작: {}:{}", bind_ip_, http_port_);
        LOG_INFO("HTTPS 블록페이지 서버 시작: {}:{}", bind_ip_, https_port_);

        return true;
    } catch (const std::exception& e) {
        running_ = false;
        if (io_context_) io_context_->stop(); // io_context_가 생성되었다면 중지 시도
        if (io_thread_.joinable()) io_thread_.join();
        https_server_.reset();
        http_server_.reset();
        io_context_.reset();
        LOG_ERROR("BlockPageResponder 시작 실패: {}", e.what());
        return false;
    }
}

void BlockPageResponder::stop() {
    if (io_context_) {
        io_context_->stop(); // io_context 이벤트 루프 중지 요청
    }
    if (io_thread_.joinable()) {
        io_thread_.join(); // io_context 스레드 종료 대기
    }
    https_server_.reset(); // server 객체 소멸 (acceptor 등 리소스 해제)
    http_server_.reset(); // 리다이렉트 server 객체 소멸
    io_context_.reset();   // io_context 객체 소멸
    running_ = false;
    LOG_INFO("Block page responder 종료");
}

