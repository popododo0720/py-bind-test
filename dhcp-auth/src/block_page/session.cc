
#include "logger.h"
#include "block_page/server.h"
#include "block_page/session.h"
#include "block_page/block_page.h"

// server.cpp 에 있는함수
int get_ssl_ex_data_index();

// 동적으로 차단페이지 생성
std::string generate_blocked_page(const std::string& hostname) {
    std::string body = block_page_html;

    // '</h1>' 태그 바로 뒤에 동적으로 생성된 도메인 정보 문단을 삽입합니다.
    const std::string insertion_tag = "</h1>";
    size_t pos = body.find(insertion_tag);
    if (pos != std::string::npos) {
        std::string domain_info = "\n    <p>요청 도메인: <strong>" + hostname + "</strong></p>";
        body.insert(pos + insertion_tag.length(), domain_info);
    }

    std::string http_response =
        "HTTP/1.1 200 OK\r\n"
        "Content-Type: text/html; charset=utf-8\r\n"
        "Content-Length: " + std::to_string(body.length()) + "\r\n"
        "Connection: close\r\n\r\n" + body;

    return http_response;
}

session::session(tcp::socket socket, asio::ssl::context& ctx)
    : stream_(std::move(socket), ctx) {}

void session::start() {
    stream_.async_handshake(asio::ssl::stream_base::server,
        [self = shared_from_this()](const boost::system::error_code& error) {
            if (!error) {
                // 핸드쉐이크 완료 후, SNI 콜백에서 저장한 호스트 이름 가져와서 사용
                std::string* hostname_ptr = static_cast<std::string*>(SSL_get_ex_data(self->stream_.native_handle(), get_ssl_ex_data_index()));
                if (hostname_ptr) {
                    self->hostname_ = *hostname_ptr;
                } else {
                    self->hostname_ = "알 수 없음";
                }
                self->do_write();
            }
        });
}

void session::do_write() {
    LOG_DEBUG("차단됨: {}", hostname_);
    response_ = generate_blocked_page(hostname_);

    asio::async_write(stream_, asio::buffer(response_),
        [self = shared_from_this()](const boost::system::error_code&, std::size_t) {
            self->stream_.async_shutdown([self](const boost::system::error_code&){});
        });
}



