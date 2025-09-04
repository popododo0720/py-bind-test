#include "app.h"

// 시그널 처리를 위한 전역 애플리케이션 포인터
std::unique_ptr<XdpApplication> g_app;

void signal_handler(int signum) {
    LOG_INFO("{} 감지, 프로그램 종료", signum);
    if (g_app) {
        g_app->stop();
    }
}

int main() {
    // rlimit 설정
    struct rlimit r = {RLIM_INFINITY, RLIM_INFINITY};
    if (setrlimit(RLIMIT_MEMLOCK, &r)) {
        LOG_ERROR("setrlimit 설정 실패: {}", strerror(errno));
    }

    // 시그널 핸들러 등록
    signal(SIGINT, signal_handler);
    signal(SIGTERM, signal_handler);

    try {
        // 소스파일 루트 디렉토리
        const std::filesystem::path config_path = "/home/human/dhcp-auth/config.yaml";

        // 설정 파일 로드
        Config config(config_path.string());

        // 애플리케이션 객체 생성 및 실행
        g_app = std::make_unique<XdpApplication>(config);
        g_app->run();

    } catch (const std::exception& e) {
        LOG_ERROR("{}", e.what());
        return 1;
    }

    LOG_INFO("DHCP AUTH ENGINE 종료");
    return 0;
}