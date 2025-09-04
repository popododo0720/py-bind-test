#include "app.h"
#include "db_manager.h"
#include "EnCrypt.h"
#include <chrono>

// 전역 원자 변수 정의
std::atomic<bool> g_running(true);

XdpApplication::XdpApplication(const Config& config)
    : config_(config) {}

XdpApplication::~XdpApplication() {
    cleanup();
}

void XdpApplication::run() {
    initialize();
    main_loop();
    // main_loop에서 빠져나온 후에도 cleanup 호출 (이중 호출 방지)
    if (g_running) {  // stop()에서 이미 cleanup()이 호출되지 않은 경우
        cleanup();
    }
}

void XdpApplication::stop() {
    g_running = false;

    // Block page responder 종료
    if (block_page_responder_) {
        block_page_responder_->stop();
    }
    
    // uptime 쓰레드 종료 대기
    if (uptime_thread_.joinable()) {
        uptime_thread_.join();
    }
    
    // 스레드 풀 종료
    if (thread_pool_) {
        thread_pool_->stop();
    }
    
    // 리소스 정리
    cleanup();
}

void XdpApplication::initialize() {
    // BPF 스켈레톤 열기 및 로드
    skel_.reset(xdp_filter_bpf__open());
    if (!skel_) {
        LOG_ERROR_AND_THROW_RUNTIME("BPF skeleton 초기화 실패");
    }

    if (xdp_filter_bpf__load(skel_.get()) != 0) {
        LOG_ERROR_AND_THROW_RUNTIME("BPF skeleton 파일 로드 실패");
    }

    // 네트워크 인터페이스에 XDP 프로그램 연결
    const auto& net_config = config_.get_net_config();
    int if_index = if_nametoindex(net_config.capture_interface.c_str());
    if (if_index == 0) {
        LOG_ERROR_AND_THROW_RUNTIME("'{}' 의 인터페이스 번호 식별 실패", net_config.capture_interface);
    }

    skel_->links.xdp_filter = bpf_program__attach_xdp(skel_->progs.xdp_filter, if_index);
    if (!skel_->links.xdp_filter) {
        LOG_ERROR_AND_THROW_RUNTIME("XDP 프로그램 연결 실패: {}", strerror(-errno));
    }
    LOG_INFO("XDP 프로그램 정상 연결: '{}'", net_config.capture_interface);
    
    // DB 동기화 시작
    const auto& db_config = config_.get_db_config();
    db_manager_ = std::make_unique<DbManager>(config_.get_packet_log_config(), config_.get_db_config());
    db_manager_->start_sync(db_config.conn_str, db_config.sync_interval_seconds, skel_.get());
    
    // 초기 데이터 로딩 완료까지 대기
    LOG_INFO("Waiting for initial database synchronization...");
    db_manager_->wait_for_initial_sync();

    // dns 싱크홀 응답기 설정
    const auto& sinkhole_config = config_.get_sinkhole_config();
    responder_ = std::make_unique<DnsSinkholeResponder>(net_config.bind_interface, sinkhole_config.ip_address);

    // http 싱크홀 응답기 설정
    http_responder_ = std::make_unique<HttpSinkholeResponder>(net_config.bind_interface);

    // Block page responder 설정
    block_page_responder_ = std::make_unique<BlockPageResponder>(sinkhole_config.ip_address);
    if (!block_page_responder_->start()) {
        LOG_ERROR_AND_THROW_RUNTIME("Block page responder 시작 실패: {}", sinkhole_config.ip_address);
    }
    LOG_INFO("Block page responder 시작: '{}'", sinkhole_config.ip_address);

    // 사용 가능한 모든 CPU 코어를 사용하여 스레드 풀 생성
    const unsigned int num_cpus = std::thread::hardware_concurrency();
    LOG_DEBUG("CPU 코어: {}", num_cpus);
    const unsigned int num_threads = num_cpus * 2; 
    std::vector<int> cpu_cores(num_threads);
    for (size_t i = 0; i < num_threads; ++i) {
      cpu_cores[i] = i % num_cpus;  // 코어당 2개씩 할당
    }
    // std::iota(cpu_cores.begin(), cpu_cores.end(), 0); // 0, 1, 2, ... num_cpus-1
    thread_pool_ = std::make_unique<ThreadPool>(cpu_cores);
    LOG_INFO("{}개 쓰레드 활성화", cpu_cores.size());

    // 링버퍼 설정
    rb_dns_ = ring_buffer__new(bpf_map__fd(skel_->maps.rb), handle_dns_event_callback, this, nullptr);
    if (!rb_dns_) {
        LOG_ERROR_AND_THROW_RUNTIME("rb_dns_ 링버퍼 생성 실패");
    }

    rb_http_ = ring_buffer__new(bpf_map__fd(skel_->maps.rb_http), handle_http_event_callback, this, nullptr);
    if (!rb_http_) {
        LOG_ERROR_AND_THROW_RUNTIME("rb_http_ 링버퍼 생성 실패");
    }
    // dns_event 객체를 위한 메모리 풀 초기화 
    dns_memory_pool_ = std::make_unique<MemoryPool<dns_event>>(config_.get_dns_memory_pool_size());
    // http_event 객체를 위한 메모리 풀 초기화
    http_memory_pool_ = std::make_unique<MemoryPool<http_event>>(config_.get_http_memory_pool_size());

    // uptime 체커시작
    start_uptime_reporter();
}

void XdpApplication::main_loop() {
    LOG_INFO("DNS 이벤트 감지중... (종료: Ctrl+C)");
    while (g_running) {
        // dns 폴링
        int err_dns = ring_buffer__poll(rb_dns_, 10);
        // http 폴링
        int err_http = ring_buffer__poll(rb_http_, 10);

        if ((err_dns < 0 && err_dns != -EINTR) ||
            (err_http < 0 && err_http != -EINTR)) {
            LOG_ERROR("링버퍼 폴링 에러");
            break;
        }
    }
}

void XdpApplication::cleanup() {
    db_manager_->stop_sync();

    if (rb_dns_) {
        ring_buffer__free(rb_dns_);
        rb_dns_ = nullptr;
    }

    if (rb_http_) {
        ring_buffer__free(rb_http_);
        rb_http_ = nullptr;
    }

    skel_.reset();
    LOG_INFO("XDP 분리 및 리소스 정리완료");
}

int XdpApplication::handle_dns_event_callback(void *ctx, void *data, size_t size) {
    if (size < sizeof(dns_event)) {
        return 0;
    }

    XdpApplication* app = static_cast<XdpApplication*>(ctx);
    const dns_event* event = static_cast<const dns_event*>(data);
   
    // 메모리 풀에서 dns_event 객체를 얻어옴
    dns_event* event_ptr = app->dns_memory_pool_->acquire();
    
    // 링버퍼의 데이터를 복사
    memcpy(event_ptr, event, sizeof(dns_event));

    // 이벤트 처리를 스레드 풀에 위임하고, 처리가 끝나면 객체를 풀에 반납
    app->thread_pool_->enqueue([app, event_ptr] {
        app->handle_dns_event(event_ptr);
        app->dns_memory_pool_->release(event_ptr);
    });
    return 0;
}

int XdpApplication::handle_http_event_callback(void *ctx, void *data, size_t size) {
    if (size < sizeof(http_event)) {
        return 0;
    }

    XdpApplication* app = static_cast<XdpApplication*>(ctx);
    const http_event* event = static_cast<const http_event*>(data);

    // 메모리 풀에서 http_event 객체를 얻어옴
    http_event* event_ptr = app->http_memory_pool_->acquire();

    // 링버퍼의 데이터를 복사
    memcpy(event_ptr, event, sizeof(http_event));

    // 이벤트 처리를 스레드 풀에 위임하고, 처리가 끝나면 객체를 풀에 반납
    app->thread_pool_->enqueue([app, event_ptr] {
        app->handle_http_event(event_ptr);
        app->http_memory_pool_->release(event_ptr);
    });
    return 0;
}

std::string XdpApplication::mac_to_string(const __u8* mac) {
    char buf[18];
    snprintf(buf, sizeof(buf), "%02x:%02x:%02x:%02x:%02x:%02x",
             mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
    return std::string(buf);
}

std::string XdpApplication::bytes_to_hex_string(const __u8* bytes, size_t len) {
    std::stringstream ss;
    ss << std::hex << std::setfill('0');
    for (size_t i = 0; i < len; ++i) {
        ss << std::setw(2) << static_cast<int>(bytes[i]);
    }
    return ss.str();
}

void XdpApplication::handle_dns_event(const dns_event* event) {
    // DbManager에서 현재 엔진 모드를 가져옵니다.
    int engine_mode = db_manager_->get_engine_mode();

    // 0: 허용, 1: 비인가도메인차단 2:유해도메인차단 
    int is_rejected = 0;

    // DNS 파싱 (스코프 밖에서도 사용하기 위해 미리 파싱)
    ParsedDnsInfo dns_info;
    parse_dns_questions(event, dns_info);

    // ACTION_DROP = 인증안된 ip로 바로차단
    // dns 파싱 결과 확인
    if (!dns_info.valid) {
        return;
    }

    // 비인가 dns 사용
    if (event->action == ACTION_DROP) {
        if (engine_mode == 1) {
            if (event->protocol == IPPROTO_TCP) {
                    responder_->send_tcp_dns_response(event, dns_info.tx_id, dns_info.questions, dns_info.query_header_and_questions_length);
            } else if (event->protocol == IPPROTO_UDP) {
                    responder_->send_udp_dns_response(event, dns_info.tx_id, dns_info.questions, dns_info.query_header_and_questions_length);
            }
        }

        is_rejected = 1;
    } 

    // === 패킷 로그 기록 ===
    add_dns_packet_log_to_db(event, engine_mode, is_rejected, dns_info);
}

void XdpApplication::handle_http_event(const http_event* event) {
    // DbManager에서 현재 엔진 모드를 가져옵니다.
    int engine_mode = db_manager_->get_engine_mode();

    // 0: 허용, 1: 비인가도메인차단 2:유해도메인차단 
    int is_rejected = 0; 

    if (event->is_tls == 1) { // https
        ParsedHttpInfo tls_info = parse_tls_sni(event);
        if (!tls_info.valid) {
            return; // SNI 파싱 실패 또는 TLS 1.3
        }

        // 호스트 
        std::string actual_host_for_db_check;
        if (tls_info.sni_host.length() > 4 && tls_info.sni_host.substr(0, 4) == "www.") {
            actual_host_for_db_check = tls_info.sni_host.substr(4); // "www." 접두사 제거    
        } else {
            actual_host_for_db_check = tls_info.sni_host;
        }

        // 포트
        std::string port_str = std::to_string(ntohs(event->dport)); 

        // 호스트와 포트를 합쳐서 해시 계산 
        std::string host_and_port_for_hash;
        host_and_port_for_hash.reserve(8 + actual_host_for_db_check.length() + 1 + port_str.length()); // "https://" + host + ":" + port
        host_and_port_for_hash = "https://";
        host_and_port_for_hash += actual_host_for_db_check;
        host_and_port_for_hash += ':';
        host_and_port_for_hash += port_str;

        unsigned char hash_result[16];
        GetEncryptedMessage(reinterpret_cast<const unsigned char*>(host_and_port_for_hash.c_str()), host_and_port_for_hash.length(), hash_result);

        std::stringstream ss;
        ss << std::hex << std::setfill('0');
        for (int i = 0; i < 16; ++i) {
            ss << std::setw(2) << static_cast<int>(hash_result[i]);
        }
        std::string hash_hex_string = ss.str();

        // 유해사이트 여부 확인
        if (db_manager_->is_domain_detrimental(tls_info.sni_host) || db_manager_->is_domain_ctas_blocked(tls_info.sni_host) || db_manager_->is_grade_https_blocked(hash_hex_string)) {
            is_rejected = 2;

            if (engine_mode == 1) {
                http_responder_->send_https_rst_response(event);
            }
        }

        // === HTTP 패킷 로그 기록 ===
        add_http_packet_log_to_db(event, engine_mode, is_rejected, tls_info);
        
        return;
    } else if (event->is_tls == 0){ // http
        ParsedHttpInfo http_info = parse_http_request(event);

        if (!http_info.valid) {
            return; // 파싱 실패
        }

        // 호스트 정규화 (www. 제거)
        std::string actual_host_for_db_check;
        if (http_info.host.length() > 4 && http_info.host.substr(0, 4) == "www.") {
            actual_host_for_db_check = http_info.host.substr(4); // "www." 접두사 제거    
        } else {
            actual_host_for_db_check = http_info.host;
        }

        // 포트
        std::string port_str = std::to_string(ntohs(event->dport)); 

        // 호스트와 포트를 합쳐서 해시 계산 
        std::string host_and_port_for_hash;
        host_and_port_for_hash.reserve(7 + actual_host_for_db_check.length() + 1 + port_str.length()); // "http://" + host + ":" + port
        host_and_port_for_hash = "http://";
        host_and_port_for_hash += actual_host_for_db_check;
        host_and_port_for_hash += ':';
        host_and_port_for_hash += port_str;

        unsigned char hash_result[16];
        GetEncryptedMessage(reinterpret_cast<const unsigned char*>(host_and_port_for_hash.c_str()), host_and_port_for_hash.length(), hash_result);

        std::stringstream ss;
        ss << std::hex << std::setfill('0');
        for (int i = 0; i < 16; ++i) {
            ss << std::setw(2) << static_cast<int>(hash_result[i]);
        }
        std::string hash_hex_string = ss.str();

        // 유해사이트 여부 확인 (기존 도메인 체크 + HTTP grade 체크)
        auto start = std::chrono::high_resolution_clock::now();
        bool is_grade_http_blocked = db_manager_->is_grade_http_path_exists(hash_hex_string, http_info.uri);
        auto end = std::chrono::high_resolution_clock::now();
        auto duration = std::chrono::duration_cast<std::chrono::nanoseconds>(end - start).count();
        
        LOG_DEBUG("HTTP normalize: {}", host_and_port_for_hash);
        LOG_DEBUG("HTTP hash: {}", hash_hex_string);
        LOG_DEBUG("HTTP url: {}", http_info.uri);
        LOG_DEBUG("Grade check: {}ns, match: {}", duration, is_grade_http_blocked);

        if (db_manager_->is_domain_detrimental(http_info.host) || 
            db_manager_->is_domain_ctas_blocked(http_info.host) || 
            is_grade_http_blocked) {
            is_rejected = 2;

            if (engine_mode == 1) {
                http_responder_->send_http_block_response(event, http_info);
            }
        }

        // === HTTP 패킷 로그 기록 ===
        add_http_packet_log_to_db(event, engine_mode, is_rejected, http_info);
        
        return;
    } else {
        return;
    }
}

// TLS SNI 파싱
ParsedHttpInfo XdpApplication::parse_tls_sni(const http_event* event) {
    ParsedHttpInfo http_info;
    http_info.valid = false;

    const __u8* data = event->payload;
    size_t len = event->payload_len;

    // 최소 TLS Record Header + Handshake Header + ClientHello Fixed Part
    if (len < 1 + 2 + 2 + 32 + 1 + 2 + 1 + 2) { // Record Type + Version + Length + Handshake Type + Length + Version + Random + Session ID Len + Cipher Suites Len + Compression Methods Len + Extensions Len
        return http_info;
    }

    // TLS Record Layer Header (5 bytes)
    // Type (1 byte): 0x16 (Handshake)
    // Version (2 bytes)
    // Length (2 bytes)
    if (data[0] != 0x16) { // Not a Handshake record
        return http_info;
    }
    __u16 tls_version = (data[1] << 8) | data[2];
    if (tls_version == 0x0304) { // TLS 1.3 ClientHello is encrypted, skip SNI parsing
        return http_info;
    }
    size_t offset = 5; // After Record Header

    // TLS Handshake Header (4 bytes)
    // Type (1 byte): 0x01 (ClientHello)
    // Length (3 bytes)
    if (data[offset] != 0x01) { // Not a ClientHello
        return http_info;
    }
    offset += 4; // After Handshake Header

    // ClientHello Fixed Part
    // Version (2 bytes)
    // Random (32 bytes)
    offset += 2 + 32;

    // Session ID (1 byte length + variable length data)
    if (offset + 1 > len) return http_info;
    size_t session_id_len = data[offset];
    offset += 1 + session_id_len;
    if (offset >= len) return http_info;

    // Cipher Suites (2 bytes length + variable length data)
    if (offset + 2 > len) return http_info;
    size_t cipher_suites_len = (data[offset] << 8) | data[offset+1];
    offset += 2 + cipher_suites_len;
    if (offset >= len) return http_info;

    // Compression Methods (1 byte length + variable length data)
    if (offset + 1 > len) return http_info;
    size_t compression_methods_len = data[offset];
    offset += 1 + compression_methods_len;
    if (offset >= len) return http_info;

    // Extensions (2 bytes length + variable length data)
    if (offset + 2 > len) return http_info; // Check if Extensions Length field exists
    size_t extensions_len = (data[offset] << 8) | data[offset+1];
    offset += 2; // After Extensions Length field

    size_t extensions_end = offset + extensions_len;
    if (extensions_end > len) extensions_end = len; // Don't read beyond payload

    while (offset + 4 <= extensions_end) { // Extension Type (2) + Extension Length (2)
        __u16 ext_type = (data[offset] << 8) | data[offset+1];
        __u16 ext_len = (data[offset+2] << 8) | data[offset+3];
        offset += 4;

        if (offset + ext_len > extensions_end) { // Extension data goes beyond extensions_end
            break;
        }

        if (ext_type == 0x0000) { // Server Name Indication (SNI) extension
            if (offset + 2 > extensions_end) break;
            size_t sni_list_len = (data[offset] << 8) | data[offset+1];
            offset += 2; // After Server Name List Length

            size_t sni_list_end = offset + sni_list_len;
            if (sni_list_end > extensions_end) sni_list_end = extensions_end;

            while (offset + 3 <= sni_list_end) { // Name Type (1) + Name Length (2)
                __u8 name_type = data[offset];
                __u16 name_len = (data[offset+1] << 8) | data[offset+2];
                offset += 3;

                if (offset + name_len > sni_list_end) { // Hostname data goes beyond sni_list_end
                    break;
                }

                if (name_type == 0x00) { // Hostname
                    http_info.sni_host.assign(reinterpret_cast<const char*>(&data[offset]), name_len);
                    http_info.valid = true;
                    return http_info; // Found SNI, return
                }
                offset += name_len;
            }
        }
        else {
            offset += ext_len; // Skip to next extension
        }
    }

    return http_info;
}

ParsedHttpInfo XdpApplication::parse_http_request(const http_event* event) {
    ParsedHttpInfo http_info;
    http_info.valid = false;

    std::string_view payload(reinterpret_cast<const char*>(event->payload), event->payload_len);

    // 1. 첫 줄 파싱 (Method, URI)
    size_t first_line_end = payload.find("\r\n");
    if (first_line_end == std::string_view::npos) {
        return http_info; // 유효한 HTTP 요청이 아님
    }
    std::string_view first_line = payload.substr(0, first_line_end);

    size_t method_end = first_line.find(' ');
    if (method_end == std::string_view::npos) {
        return http_info;
    }
    http_info.method = first_line.substr(0, method_end);

    size_t uri_start = method_end + 1;
    size_t uri_end = first_line.find(' ', uri_start);
    if (uri_end == std::string_view::npos) {
        return http_info;
    }
    http_info.uri = first_line.substr(uri_start, uri_end - uri_start);

    // 2. Host 헤더 파싱
    size_t headers_start = first_line_end + 2;
    std::string_view headers_part = payload.substr(headers_start);
    
    size_t current_pos = 0;
    while(current_pos < headers_part.length()) {
        size_t header_line_end = headers_part.find("\r\n", current_pos);
        if (header_line_end == std::string_view::npos) {
            break; // 헤더 끝
        }
        std::string_view header_line = headers_part.substr(current_pos, header_line_end - current_pos);
        
        // 대소문자 구분 없이 "Host:" 로 시작하는지 확인
        if (header_line.length() > 5 && 
            (header_line[0] == 'H' || header_line[0] == 'h') &&
            (header_line[1] == 'o' || header_line[1] == 'o') &&
            (header_line[2] == 's' || header_line[2] == 's') &&
            (header_line[3] == 't' || header_line[3] == 't') &&
            header_line[4] == ':') {
            
            size_t host_start = 5;
            // 공백 건너뛰기
            while(host_start < header_line.length() && header_line[host_start] == ' ') {
                host_start++;
            }
            std::string_view raw_host = header_line.substr(host_start);
            size_t colon_pos = raw_host.find(':');
            if (colon_pos != std::string_view::npos) {
                http_info.host = raw_host.substr(0, colon_pos);
            } else {
                http_info.host = raw_host;
            }
            break; // Host 찾았으므로 중단
        }
        current_pos = header_line_end + 2;
    }

    http_info.valid = true;
    return http_info;
}

void XdpApplication::add_dns_packet_log_to_db(const dns_event* event, int engine_mode, int is_rejected, const ParsedDnsInfo& dns_info) {
    if (!event) {
        LOG_ERROR("add_packet_log_to_db: event가 null입니다");
        return;
    }
    if (!dns_info.valid || dns_info.questions.empty()) {
        return;
    }
    std::string qname = dns_info.questions[0].second;
    if (qname.empty()) {
        return;
    }
    // PacketLogEntry를 메모리 풀에서 가져옴
    PacketLogEntry* entry = db_manager_->acquire_packet_log_entry();
    if (!entry) {
        LOG_ERROR("add_packet_log_to_db: 메모리 풀에서 entry 획득 실패");
        return;
    }
    try {
        char src_ip[INET_ADDRSTRLEN], dst_ip[INET_ADDRSTRLEN];
        if (inet_ntop(AF_INET, &event->saddr, src_ip, sizeof(src_ip)) == nullptr) {
            entry->src_addr = "0.0.0.0";
        } else {
            entry->src_addr = src_ip;
        }
        if (inet_ntop(AF_INET, &event->daddr, dst_ip, sizeof(dst_ip)) == nullptr) {
            entry->dst_addr = "0.0.0.0";
        } else {
            entry->dst_addr = dst_ip;
        }
        entry->src_port = ntohs(event->sport);
        entry->dst_port = ntohs(event->dport);
        entry->engine_mode = engine_mode;
        entry->is_rejected = is_rejected;
        entry->query = qname;
        entry->timestamp = get_current_timestamp();
        db_manager_->add_packet_log(entry);
    } catch (const std::exception& e) {
        LOG_ERROR_AND_THROW_RUNTIME("패킷 로그 추가 중 예외 발생: {}", e.what());
        db_manager_->release_packet_log_entry(entry);
    } catch (...) {
        LOG_ERROR("패킷 로그 추가 중 알 수 없는 예외 발생");
        db_manager_->release_packet_log_entry(entry);
    }
}

// dns 쿼리 파싱
void XdpApplication::parse_dns_questions(const dns_event* event, ParsedDnsInfo& dns_info) {
    dns_info = {0, {}, 0, false};
    const __u8* dns_payload_start = event->payload;
    int dns_payload_len = event->payload_len;

    if (event->protocol == IPPROTO_TCP) {
        if (dns_payload_len > 2) {
            dns_payload_start += 2; // TCP는 2바이트 길이 필드 스킵
            dns_payload_len -= 2;
        } else {
            LOG_DEBUG("TCP DNS 페이로드가 너무 짧습니다: {} bytes", event->protocol);
            return ;
        }
    }

    if (dns_payload_len < static_cast<int>(sizeof(dnshdr))) {
        LOG_DEBUG("DNS 페이로드가 DNS 헤더보다 짧습니다: {} bytes (Proto: {})", dns_payload_len, event->protocol);
        return ;
    }

    const dnshdr* req_dnsh = (const dnshdr*)dns_payload_start;

    // DNS 쿼리인지 응답인지 확인
    __u16 flags = ntohs(req_dnsh->flags);
    bool is_query = (flags & 0x8000) == 0;  // QR 비트가 0이면 쿼리
    
    if (!is_query) {
        LOG_DEBUG("DNS 쿼리가 아닙니다 (Proto: {})", event->protocol);
        return ; 
    }

    dns_info.tx_id = req_dnsh->id; // 네트워크 바이트 순서 그대로 유지

    __u16 qdcount = ntohs(req_dnsh->qdcount);
    // 질문이 없는 패킷도 유효할 수 있으나, 싱크홀 응답은 질문 기반으로 생성되므로 qdcount > 0 가정.
    // 만약 qdcount == 0 이어도 파싱 자체는 성공으로 볼 수 있다면 valid=true로 설정 가능.
    // 여기서는 질문이 있어야 유효한 파싱으로 간주.
    if (qdcount == 0) {
        LOG_DEBUG("DNS 쿼리에 질문이 없습니다 (qdcount=0). (Proto: {})", event->protocol);
        return ; // 질문이 없으면 싱크홀 대상이 아님
    }

    int offset = sizeof(dnshdr);
    for (int i = 0; i < qdcount; ++i) {
        int question_start_offset = offset; // 이 오프셋은 DNS 메시지 시작부터의 오프셋
        std::string qname = responder_->parse_qname(dns_payload_start, &offset, dns_payload_len); // offset은 파싱 후 다음 위치로 업데이트됨
        if (qname.empty() || offset + 4 > dns_payload_len) { // QTYPE+QCLASS (4바이트) 공간 확인
            LOG_DEBUG("잘못된 형식의 DNS 질문 #{} 파싱 실패 ({} 프로토콜)", i + 1, event->protocol == IPPROTO_TCP ? "TCP" : "UDP");
            dns_info.questions.clear();
            dns_info.valid = false;
            return ; 
        }
        dns_info.questions.push_back({question_start_offset, qname});
        offset += 4; // QTYPE (2 bytes) + QCLASS (2 bytes)
    }
    dns_info.query_header_and_questions_length = offset; // 최종 offset이 헤더+질문 전체 길이
    dns_info.valid = true;
    return ;
}

void XdpApplication::print_log(const dns_event* event, int engine_mode) {
    char src_ip[INET_ADDRSTRLEN];
    char dst_ip[INET_ADDRSTRLEN];

    inet_ntop(AF_INET, &event->saddr, src_ip, sizeof(src_ip));
    inet_ntop(AF_INET, &event->daddr, dst_ip, sizeof(dst_ip));

    std::string smac_str = mac_to_string(event->smac);
    std::string dmac_str = mac_to_string(event->dmac);

    const char* action_str = event->action == ACTION_PASS ? "PASS" : "DROP";
    const char* mode_str = (engine_mode == 1) ? "BLOCK" : "MONITOR";

    __u16 tx_id = 0;
    std::string qname = "N/A";

    // Try to parse DNS info only for UDP and TCP packets
    if (event->protocol == IPPROTO_UDP || event->protocol == IPPROTO_TCP) {
        const __u8* dns_payload_start = event->payload;
        int dns_payload_len = event->payload_len;

        if (event->protocol == IPPROTO_TCP) {
            if (dns_payload_len > 2) {
                dns_payload_start += 2; // Skip 2-byte length field for TCP
                dns_payload_len -= 2;
            } else {
                dns_payload_len = 0; // Mark as invalid for parsing
            }
        }

        if (dns_payload_len > static_cast<int>(sizeof(dnshdr))) {
            tx_id = ntohs(*((uint16_t*)dns_payload_start));
            int offset = sizeof(dnshdr);
            qname = responder_->parse_qname(dns_payload_start, &offset, dns_payload_len);
        } else if (dns_payload_len >= 2) {
            // If we can't parse the full qname, at least get the tx_id
            tx_id = ntohs(*((uint16_t*)dns_payload_start));
        }
    }

    // TCP SEQ/ACK는 BPF에서 네트워크 바이트 순서로 전달되므로, 로깅 시점에만 호스트 바이트 순서로 변환
    std::string log_msg = std::format(
        "[{}] SMAC: {}, DMAC: {}, Proto: {:#06x}, TTL: {}, PROTO: {}, SRC: {}, DST: {}, SPORT: {}, DPORT: {}, SEQ: {:#x}, ACK: {:#x}, PAYLOAD_LEN: {}, DNS_TXID: {:#06x}, QNAME: {}, MODE: {}",
        action_str, smac_str, dmac_str, ntohs(event->h_proto), event->ttl, event->protocol,
        src_ip, dst_ip, ntohs(event->sport), ntohs(event->dport), ntohl(event->seq), ntohl(event->ack_seq), event->payload_len, tx_id, qname, mode_str);

    if (event->vlan_id > 0) {
        log_msg = std::format("VLAN: {}, {}", event->vlan_id, log_msg);
    }

    LOG_DEBUG(log_msg);
}

void XdpApplication::start_uptime_reporter() {
    LOG_INFO("uptime reporter 시작");
    auto start_time = std::chrono::steady_clock::now();
    uptime_thread_ = std::thread([start_time, this]() {
        while (g_running) {
            int64_t uptime = std::chrono::duration_cast<std::chrono::seconds>(std::chrono::steady_clock::now() - start_time).count();
            db_manager_->insert_uptime(uptime);
            std::this_thread::sleep_for(std::chrono::seconds(1));
        }
    });
}

void XdpApplication::add_http_packet_log_to_db(const http_event* event, int engine_mode, int is_rejected, const ParsedHttpInfo& http_info) {
    if (!event) {
        LOG_ERROR("add_http_packet_log_to_db: event가 null입니다");
        return;
    }
    if (!http_info.valid || (http_info.host.empty() && http_info.sni_host.empty())) {
        return;
    }
    
    // HttpPacketLogEntry를 메모리 풀에서 가져옴
    HttpPacketLogEntry* entry = db_manager_->acquire_http_packet_log_entry();
    if (!entry) {
        LOG_ERROR("add_http_packet_log_to_db: 메모리 풀에서 entry 획득 실패");
        return;
    }
    try {
        char src_ip[INET_ADDRSTRLEN], dst_ip[INET_ADDRSTRLEN];
        if (inet_ntop(AF_INET, &event->saddr, src_ip, sizeof(src_ip)) == nullptr) {
            entry->src_addr = "0.0.0.0";
        } else {
            entry->src_addr = src_ip;
        }
        if (inet_ntop(AF_INET, &event->daddr, dst_ip, sizeof(dst_ip)) == nullptr) {
            entry->dst_addr = "0.0.0.0";
        } else {
            entry->dst_addr = dst_ip;
        }
        entry->src_port = ntohs(event->sport);
        entry->dst_port = ntohs(event->dport);
        entry->is_tls = event->is_tls;
        entry->engine_mode = engine_mode;
        entry->is_rejected = is_rejected;
        if (entry->is_tls == 1) { //https
            entry->host = http_info.sni_host;
            entry->url = "";
        } else { //http
            entry->host = http_info.host;
            entry->url = http_info.uri;
        }
        
        entry->timestamp = get_current_timestamp();
        db_manager_->add_http_packet_log(entry);
    } catch (const std::exception& e) {
        LOG_ERROR_AND_THROW_RUNTIME("HTTP 패킷 로그 추가 중 예외 발생: {}", e.what());
        db_manager_->release_http_packet_log_entry(entry);
    } catch (...) {
        LOG_ERROR("HTTP 패킷 로그 추가 중 알 수 없는 예외 발생");
        db_manager_->release_http_packet_log_entry(entry);
    }
}