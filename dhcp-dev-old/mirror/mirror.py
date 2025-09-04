import sys
import mirror_cpp

def run_xdp(interface="enp5s0", bpf_prog_path="./mirror/bpf/xdp_filter.bpf.o"):
    """XDP를 통한 패킷 캡처를 시작한다."""
    print(f"[Mirror] Starting XDP capture on {interface}")
    return mirror_cpp.run_packet_capture(interface, bpf_prog_path)

def main():
    """Mirror 세부 기능들을 위한 메인 함수"""
    if len(sys.argv) > 1:
        command = sys.argv[1]
        
        if command == "capture":
            interface = sys.argv[2] if len(sys.argv) > 2 else "enp5s0"
            bpf_path = sys.argv[3] if len(sys.argv) > 3 else "./mirror/bpf/xdp_filter.bpf.o"
            return run_xdp(interface, bpf_path)
        elif command == "help":
            print("Mirror commands:")
            print("  capture [interface] [bpf_path] - Start XDP packet capture")
            print("  help - Show this help message")
            return 0
        else:
            print(f"Unknown command: {command}")
            return 1
    else:
        # 기본 동작: 캡처 시작
        return run_xdp()

if __name__ == "__main__":
    sys.exit(main())

