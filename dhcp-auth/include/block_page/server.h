#pragma once

#include <filesystem>
#include <shared_mutex>

#include <boost/asio/ip/tcp.hpp>
#include <boost/asio/ssl.hpp>
#include <openssl/x509.h>
#include <openssl/evp.h>

#include "config.h"
#include "block_page/lru_cache.h"

namespace asio = boost::asio;
using tcp = boost::asio::ip::tcp;

// SSL extra data에 호스트 이름을 저장하기 위한 인덱스를 반환합니다.
int get_ssl_ex_data_index();

// 반송페이지 보내는 서버 클래스
class server {
public:
    server(asio::io_context& io_context, uint16_t port, const std::string& bind_ip);
    ~server();

private:
    void do_accept();
    static int sni_callback(SSL* ssl, int* data, void* arg);
    std::pair<std::shared_ptr<X509>, std::shared_ptr<EVP_PKEY>> generate_cert_and_key(const std::string& domain);

    asio::ip::tcp::acceptor acceptor_;
    asio::ssl::context ctx_;
    X509* ca_cert_ = nullptr;
    EVP_PKEY* ca_key_ = nullptr;

    std::shared_mutex cache_mutex_;
    using CertKeyPair = std::pair<std::shared_ptr<X509>, std::shared_ptr<EVP_PKEY>>;
    LRUCache<std::string, CertKeyPair> cert_cache_;
};