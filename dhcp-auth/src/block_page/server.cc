#include <filesystem>

#include <boost/asio/ip/address.hpp>
#include <openssl/pem.h>
#include <openssl/err.h>
#include <openssl/x509v3.h>
#include <openssl/bn.h>

#include "logger.h"
#include "block_page/server.h"
#include "block_page/session.h"

namespace {
    // SSL 객체 소멸 시 extra data에 저장된 std::string 포인터를 해제하는 콜백
    void free_ssl_ex_data([[maybe_unused]] void* parent, void* ptr, [[maybe_unused]] CRYPTO_EX_DATA* ad, [[maybe_unused]] int idx, [[maybe_unused]] long argl, [[maybe_unused]] void* argp) {
        if (ptr) {
            delete static_cast<std::string*>(ptr);
        }
    }

    // SSL_get_ex_new_index는 스레드에 안전하지 않으므로, 전역적으로 한 번만 호출합니다.
    int create_ssl_ex_data_index() {
        return SSL_get_ex_new_index(0, nullptr, nullptr, nullptr, free_ssl_ex_data);
    }

    // 헬퍼 함수: X509 확장을 추가합니다.
    void add_ext(X509* cert, int nid, const char* value, X509* issuer_cert) {
        X509_EXTENSION *ex;
        X509V3_CTX ctx;
        X509V3_set_ctx_nodb(&ctx);
        X509V3_set_ctx(&ctx, cert, issuer_cert, nullptr, nullptr, 0);
        ex = X509V3_EXT_conf_nid(nullptr, &ctx, nid, value);
        if (!ex) {
            throw std::runtime_error("Failed to create X509 extension: " + std::string(value));
        }
        X509_add_ext(cert, ex, -1);
        X509_EXTENSION_free(ex);
    }

    // 헬퍼 함수: IP 주소인지 확인합니다.
    bool is_ip_address(const std::string& domain) {
        boost::system::error_code ec;
        boost::asio::ip::make_address(domain, ec);
        return !ec;
    }
}

int get_ssl_ex_data_index() {
    static int g_ssl_ex_data_index = create_ssl_ex_data_index();
    return g_ssl_ex_data_index;
}

// 서버 생성자
server::server(asio::io_context& io_context, uint16_t port, const std::string& bind_ip)
    : acceptor_(io_context, tcp::endpoint(asio::ip::make_address(bind_ip), port)),
    //   ctx_(asio::ssl::context::tlsv13),
      ctx_(asio::ssl::context::tls),
      cert_cache_(128) {

    // ca 파일 경로 구성
    const std::filesystem::path base_path = PROJECT_SOURCE_DIR;
    const std::filesystem::path ca_cert_path = base_path / "ssl" / "rootCA.crt";
    const std::filesystem::path ca_key_path = base_path / "ssl" / "rootCA.key";

    // ca 인증서 로드
    FILE* ca_cert_file = fopen(ca_cert_path.c_str(), "r");
    if (!ca_cert_file) {
        LOG_ERROR_AND_THROW_RUNTIME("CA certificate 파일 열기 실패: {}", ca_cert_path.string());
    }
    ca_cert_ = PEM_read_X509(ca_cert_file, nullptr, nullptr, nullptr);
    fclose(ca_cert_file);
    if (!ca_cert_) {
        LOG_ERROR_AND_THROW_RUNTIME("CA certificate 파일 읽기 실패");
    }

    // ca 개인 키 로드
    FILE* ca_key_file = fopen(ca_key_path.c_str(), "r");
    if (!ca_key_file) {
        LOG_ERROR_AND_THROW_RUNTIME("CA key 파일 열기 실패: {}", ca_key_path.string());
    }
    ca_key_ = PEM_read_PrivateKey(ca_key_file, nullptr, nullptr, nullptr);
    fclose(ca_key_file);
    if (!ca_key_) {
        LOG_ERROR_AND_THROW_RUNTIME("CA key 파일 읽기 실패");
    }

    // 검증
    if (!X509_check_private_key(ca_cert_, ca_key_)) {
        LOG_ERROR_AND_THROW_RUNTIME("CA 인증서와 개인키가 일치하지 않습니다");
    }

    ctx_.set_options(asio::ssl::context::default_workarounds | asio::ssl::context::no_sslv2 | asio::ssl::context::single_dh_use);
    SSL_CTX_set_tlsext_servername_callback(ctx_.native_handle(), server::sni_callback);
    SSL_CTX_set_tlsext_servername_arg(ctx_.native_handle(), this);

    do_accept();
}

server::~server() {
    if (ca_cert_) X509_free(ca_cert_);
    if (ca_key_) EVP_PKEY_free(ca_key_);
}

void server::do_accept() {
    acceptor_.async_accept([this](const boost::system::error_code& error, tcp::socket socket) {
        if (!error) {
            std::make_shared<session>(std::move(socket), ctx_)->start();
        }
        do_accept();
    });
}

int server::sni_callback(SSL *ssl, [[maybe_unused]] int *ad, void *arg) {
    server* self = static_cast<server*>(arg);
    const char* servername = SSL_get_servername(ssl, TLSEXT_NAMETYPE_host_name);
    if (!servername) {
        return SSL_TLSEXT_ERR_NOACK;
    }

    std::string hostname(servername);
    // 세션에서 사용할 수 있도록 호스트 이름을 SSL extra data에 저장합니다.
    // 이 포인터는 session 소멸자에서 해제됩니다.
    auto* hostname_ptr = new std::string(hostname);
    SSL_set_ex_data(ssl, get_ssl_ex_data_index(), hostname_ptr);

    std::shared_ptr<X509> cert;
    std::shared_ptr<EVP_PKEY> pkey;

    // 1. 읽기 잠금으로 캐시를 확인합니다.
    {
        std::shared_lock<std::shared_mutex> lock(self->cache_mutex_);
        auto cached_pair = self->cert_cache_.get(hostname);
        if (cached_pair) {
            cert = cached_pair->first;
            pkey = cached_pair->second;
        }
    }

    // 2. 캐시에 없으면 쓰기 잠금으로 전환하여 생성합니다.
    if (!cert) {
        std::unique_lock<std::shared_mutex> lock(self->cache_mutex_);
        // Double-checked locking: 다른 스레드가 생성했는지 다시 확인합니다.
        auto cached_pair = self->cert_cache_.get(hostname);
        if (cached_pair) {
            cert = cached_pair->first;
            pkey = cached_pair->second;
        } else {
            LOG_DEBUG("[{}] 캐시 미스, 새로운 인증서 제작", hostname);
            auto new_cert_pair = self->generate_cert_and_key(hostname);
            self->cert_cache_.put(hostname, new_cert_pair);
            cert = new_cert_pair.first;
            pkey = new_cert_pair.second;
            LOG_DEBUG("[{}] 새로운 인증서 제작 완료", hostname);
        }
    }

    SSL_use_certificate(ssl, cert.get());
    SSL_use_PrivateKey(ssl, pkey.get());

    return SSL_TLSEXT_ERR_OK;
}

std::pair<std::shared_ptr<X509>, std::shared_ptr<EVP_PKEY>> server::generate_cert_and_key(const std::string& domain) {
    // 1. 새 ECDSA 키 쌍 생성
    EVP_PKEY* pkey_raw = nullptr;
    EVP_PKEY_CTX* pctx = EVP_PKEY_CTX_new_from_name(nullptr, "EC", nullptr);
    if (!pctx) {
        LOG_ERROR_AND_THROW_RUNTIME("EVP_PKEY_CTX 생성 실패");
    }

    if (EVP_PKEY_keygen_init(pctx) <= 0) {
        EVP_PKEY_CTX_free(pctx);
        LOG_ERROR_AND_THROW_RUNTIME("EVP_PKEY_keygen_init 실패");
    }
    if (EVP_PKEY_CTX_set_ec_paramgen_curve_nid(pctx, NID_X9_62_prime256v1) <= 0) {
        EVP_PKEY_CTX_free(pctx);
        LOG_ERROR_AND_THROW_RUNTIME("EVP_PKEY_CTX_set_ec_paramgen_curve_nid 실패");
    }
    if (EVP_PKEY_keygen(pctx, &pkey_raw) <= 0) {
        EVP_PKEY_CTX_free(pctx);
        LOG_ERROR_AND_THROW_RUNTIME("EVP_PKEY_keygen 실패");
    }
    EVP_PKEY_CTX_free(pctx);

    std::shared_ptr<EVP_PKEY> pkey(pkey_raw, EVP_PKEY_free);

     // 2. 새 X.509 인증서 생성
    std::shared_ptr<X509> cert(X509_new(), X509_free);
    if (!cert) {
        LOG_ERROR_AND_THROW_RUNTIME("X509_new 실패");
    }
    X509_set_version(cert.get(), 2); // v3

    // 시리얼 번호 설정 (현재 시간 기반)
    ASN1_INTEGER_set(X509_get_serialNumber(cert.get()), static_cast<long>(time(nullptr)));

    // 유효 기간 설정 (1년)
    X509_gmtime_adj(X509_getm_notBefore(cert.get()), 0);
    X509_gmtime_adj(X509_getm_notAfter(cert.get()), 31536000L);

    // 공개키 설정
    X509_set_pubkey(cert.get(), pkey.get());

    // 주체(Subject) 및 발급자(Issuer) 이름 설정
    X509_NAME* name = X509_get_subject_name(cert.get());
    X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, (const unsigned char*)domain.c_str(), -1, -1, 0);
    X509_set_issuer_name(cert.get(), X509_get_subject_name(ca_cert_));

    // 3. X.509 v3 확장 추가
    add_ext(cert.get(), NID_basic_constraints, "CA:FALSE", ca_cert_);
    add_ext(cert.get(), NID_subject_key_identifier, "hash", ca_cert_);
    add_ext(cert.get(), NID_authority_key_identifier, "keyid,issuer", ca_cert_);
    std::string san = (is_ip_address(domain) ? "IP:" : "DNS:") + domain;
    add_ext(cert.get(), NID_subject_alt_name, san.c_str(), ca_cert_);

    // 4. CA 키로 서명
    if (X509_sign(cert.get(), ca_key_, EVP_sha256()) == 0) {
        LOG_ERROR_AND_THROW_RUNTIME("CA 서명 실패");
    }

    LOG_DEBUG("[{}] 인증서 생성 완료", domain);

    return {cert, pkey};
}