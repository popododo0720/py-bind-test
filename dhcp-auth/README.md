# 0. 사전 설치
```
sudo apt update
sudo apt install libyaml-cpp-dev
sudo apt install postgresql -y
```

# 1. 빌드 디렉토리 생성
```
mkdir build && cd build
```

# 2. CMake 설정 (Ninja 사용)
### Debug 빌드 → LogLevel::Debug 사용
```
cmake -G Ninja ..
```

### Release 빌드 → LogLevel::Info 사용  
```
cmake -G Ninja -DCMAKE_BUILD_TYPE=Release ..
```

# 3. 빌드 실행
```
ninja
```

# 4. 실행 
```
./udss-engine
```