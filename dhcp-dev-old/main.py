import sys
import os

# Try different import paths for the pybind11 module
try:
    import mirror_cpp
except ImportError:
    try:
        from mirror.src import mirror_cpp
    except ImportError:
        # Add the build directory to Python path
        import runfiles
        r = runfiles.Create()
        mirror_cpp_path = r.Rlocation("_main/mirror/src/mirror_cpp.so")
        if mirror_cpp_path:
            import importlib.util
            spec = importlib.util.spec_from_file_location("mirror_cpp", mirror_cpp_path)
            mirror_cpp = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mirror_cpp)
        else:
            raise ImportError("Could not find mirror_cpp module")

def main():
    interface = "enp5s0"
    bpf_prog_path = "./mirror/bpf/xdp_filter.bpf.o"
    
    if len(sys.argv) > 1:
        interface = sys.argv[1]
    
    if len(sys.argv) > 2:
        bpf_prog_path = sys.argv[2]

    print(f"Starting XDP packet capture through Python...")
    print(f"Calling C++ main function with interface: {interface}")
    
    # C++ main 함수 호출
    result = mirror_cpp.run_packet_capture(interface, bpf_prog_path)
    
    print(f"Packet capture finished with result: {result}")
    return result

if __name__ == "__main__":
    sys.exit(main())