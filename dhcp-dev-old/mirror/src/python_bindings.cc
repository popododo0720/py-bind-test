#include <pybind11/pybind11.h>
#include <pybind11/stl.h>
#include "mirror/include/ring_buffer_reader.h"

// cpp_main 함수 선언 (main.cc에서 정의됨)
int cpp_main(const std::string& interface, const std::string& bpf_prog_path);

PYBIND11_MODULE(mirror_cpp, m) {
    m.doc() = "XDP Ring Buffer Reader Python Bindings";
    
    // cpp_main 함수를 Python에서 호출 가능하게 바인딩
    m.def("run_packet_capture", &cpp_main, 
          "Start XDP packet capture",
          pybind11::arg("interface") = "eth0",
          pybind11::arg("bpf_prog_path") = "./mirror/bpf/xdp_filter.bpf.o");
    
    // packet_data 구조체 바인딩 (선택적)
    pybind11::class_<packet_data>(m, "PacketData")
        .def_readwrite("src_ip", &packet_data::src_ip)
        .def_readwrite("dst_ip", &packet_data::dst_ip)
        .def_readwrite("src_port", &packet_data::src_port)
        .def_readwrite("dst_port", &packet_data::dst_port)
        .def_readwrite("protocol", &packet_data::protocol)
        .def_readwrite("packet_len", &packet_data::packet_len);
}