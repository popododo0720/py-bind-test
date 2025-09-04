# cmake 최소버전
cmake_minimum_required(VERSION 3.25)

# 프로젝트 설정
project(dhcp-auth 
    VERSION 0.1.0 
    LANGUAGES C CXX
    DESCRIPTION "DHCP AUTH Engine"
)

# 글로벌 세팅
set_property(GLOBAL PROPERTY USE_FOLDERS ON)  # IDE 폴더정리기능 활성화화
set(CMAKE_POSITION_INDEPENDENT_CODE ON)      # PCI 기본활성화

# 컴파일러 설정
#set(CMAKE_C_COMPILER clang)
#set(CMAKE_CXX_COMPILER clang++)
set(CMAKE_C_COMPILER /home/human/gcc-15/bin/gcc)
set(CMAKE_CXX_COMPILER /home/human/gcc-15/bin/g++)

# ccache 설정추가
set(CMAKE_C_COMPILER_LAUNCHER ccache)
set(CMAKE_CXX_COMPILER_LAUNCHER ccache)

# C/C++ 설정
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_C_STANDARD 17)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

# 빌드 타입 기본값
if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Debug CACHE STRING "Build type not set, defaulting to Debug" FORCE)
endif()

# 컴파일러 최적화 설정
set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -Wall -Wextra -Wpedantic")
set(CMAKE_CXX_FLAGS_DEBUG "-g -O0 -DDEBUG")
set(CMAKE_CXX_FLAGS_RELEASE "-O3 -DNDEBUG -march=native -flto")

# 의존성
find_package(PkgConfig REQUIRED)
pkg_check_modules(LIBBPF REQUIRED libbpf)
pkg_check_modules(YAMLCPP REQUIRED yaml-cpp)
#pkg_check_modules(LIBPQ REQUIRED libpq)
find_package(PostgreSQL REQUIRED)

# include 디렉토리
include_directories(
    ${LIBBPF_INCLUDE_DIRS}
    ${YAMLCPP_INCLUDE_DIRS}
    #    ${LIBPQ_INCLUDE_DIRS}
    #/opt/pgsql-16/include
    ${PostgreSQL_INCLUDE_DIRS}
    src
    include
    ${CMAKE_SOURCE_DIR}/vendor/concurrentqueue
)

# 라이브러리
link_directories(
    ${LIBBPF_LIBRARY_DIRS}
    ${YAMLCPP_LIBRARY_DIRS}
    #    ${LIBPQ_LIBRARY_DIRS}
    #/opt/pgsql-16/lib
)

# vmlinux.h 생성 (없을 경우)
set(VMLINUX_H ${CMAKE_BINARY_DIR}/vmlinux.h)
if(NOT EXISTS ${VMLINUX_H})
    message(STATUS "Generating vmlinux.h")
    execute_process(
        COMMAND bpftool btf dump file /sys/kernel/btf/vmlinux format c
        OUTPUT_FILE ${VMLINUX_H}
        RESULT_VARIABLE BTF_RESULT
    )
    if(NOT BTF_RESULT EQUAL 0)
        message(FATAL_ERROR "Failed to generate vmlinux.h")
    endif()
endif()

# BPF 소스 파일
set(BPF_SOURCE_C ${CMAKE_SOURCE_DIR}/bpf/xdp_filter.bpf.c)
set(BPF_OBJECT ${CMAKE_BINARY_DIR}/xdp_filter.bpf.o)

# BPF 오브젝트 빌드를 위한 커스텀 타겟
add_custom_command(
    OUTPUT ${BPF_OBJECT}
    COMMAND clang -g -O2 -target bpf -D__BPF_TARGET__ -D__TARGET_ARCH_x86_64 -I${CMAKE_SOURCE_DIR}/src -I${CMAKE_SOURCE_DIR}/include -I${CMAKE_BINARY_DIR} -c ${BPF_SOURCE_C} -o ${BPF_OBJECT}
    DEPENDS ${BPF_SOURCE_C} ${VMLINUX_H} ${CMAKE_SOURCE_DIR}/include/common.h
    COMMENT "Compiling BPF code ${BPF_SOURCE_C}"
)

add_custom_target(bpf_target DEPENDS ${BPF_OBJECT})

# BPF 스켈레톤 헤더 생성
set(BPF_SKELETON_H ${CMAKE_BINARY_DIR}/xdp_filter.skel.h)
add_custom_command(
    OUTPUT ${BPF_SKELETON_H}
    COMMAND bpftool gen skeleton ${BPF_OBJECT} > ${BPF_SKELETON_H}
    DEPENDS ${BPF_OBJECT}
    COMMENT "Generating BPF skeleton header"
)

# 스켈레톤 생성을 위한 커스텀 타겟
add_custom_target(bpf_skeleton_target DEPENDS ${BPF_SKELETON_H})

# 소스파일
file(GLOB_RECURSE LOADER_SOURCES "src/*.cc" "src/*.cpp" "src/*.c")
# bpf 파일 제외
list(FILTER LOADER_SOURCES EXCLUDE REGEX ".*\\.bpf\\.(c|cc|cpp)$")
# 헤더파일
file(GLOB_RECURSE LOADER_HEADERS "include/*.h" "include/*.hpp" "src/*.h" "src/*.hpp")

# 소스, 헤더
add_executable(${PROJECT_NAME} ${LOADER_SOURCES})

# 스켈레톤 헤더에 대한 의존성 추가
add_dependencies(${PROJECT_NAME} bpf_skeleton_target)

# 생성된 헤더파일을 찾을 수 있도록 include 경로 추가
target_include_directories(${PROJECT_NAME} PRIVATE ${CMAKE_BINARY_DIR})

# 프로젝트 소스 디렉토리 컴파일 정의에 추가
target_compile_definitions(${PROJECT_NAME}
    PRIVATE
    "PROJECT_SOURCE_DIR=\"${CMAKE_SOURCE_DIR}\""
)

# 빌드 타입에 따라 CURRENT_LOG_LEVEL
if(CMAKE_BUILD_TYPE STREQUAL "Release")
  target_compile_definitions(${PROJECT_NAME} PRIVATE CURRENT_LOG_LEVEL=1)
else()
  target_compile_definitions(${PROJECT_NAME} PRIVATE CURRENT_LOG_LEVEL=0)
endif()

# Boost 라이브러리를 찾습니다.
find_package(Boost 1.74.0 REQUIRED COMPONENTS system filesystem)

# OpenSSL 라이브러리를 찾습니다.
find_package(OpenSSL REQUIRED)

# 스레드 라이브러리를 찾습니다.
find_package(Threads REQUIRED)

# 라이브러리 링크
target_link_libraries(${PROJECT_NAME} PRIVATE
    bpf
    yaml-cpp
    pq
    ${PostgreSQL_LIBRARIES}
    OpenSSL::SSL
    OpenSSL::Crypto
)

# GNU 확장 관련 경고 비활성화
target_compile_options(${PROJECT_NAME} PRIVATE
    -Wno-gnu-conditional-omitted-operand
    -Wno-gnu-zero-variadic-macro-arguments
)

# 컴파일러 플래그 추가
target_compile_options(${PROJECT_NAME} PRIVATE 
    ${LIBBPF_CFLAGS_OTHER} 
    ${YAMLCPP_CFLAGS_OTHER} 
    ${LIBPQ_CFLAGS_OTHER}
)

# Release 빌드에서 추가 최적화
if(CMAKE_BUILD_TYPE STREQUAL "Release")
    target_compile_options(${PROJECT_NAME} PRIVATE -ffast-math -funroll-loops)
endif()



