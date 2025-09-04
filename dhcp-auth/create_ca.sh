#!/bin/bash

# 스크립트가 위치한 디렉토리를 기준으로 'ssl' 폴더 경로를 설정합니다.
BASE_DIR=$(dirname "$0")
SSL_DIR="$BASE_DIR/ssl"

# 'ssl' 폴더가 존재하지 않으면 생성합니다.
echo "'ssl' 폴더를 확인하고, 없으면 생성합니다..."
mkdir -p "$SSL_DIR"

# --- 설정 변수 ---
KEY_FILE="$SSL_DIR/rootCA.key"
PEM_FILE="$SSL_DIR/rootCA.pem"
CRT_FILE="$SSL_DIR/rootCA.crt"
DAYS=3650
SUBJECT="/CN=CoremaxTech ECDSA CA"

# 1. 루트 CA 개인키 생성 (ECDSA)
echo "루트 CA 개인키를 생성합니다 (ECDSA prime256v1)..."
openssl ecparam -name prime256v1 -genkey -out "$KEY_FILE"
if [ $? -ne 0 ]; then
    echo "오류: ECDSA 개인키 생성에 실패했습니다."
    exit 1
fi

# 2. 자체 서명된 루트 CA 인증서 생성 (PEM 형식)
echo "루트 CA 인증서(PEM)를 생성합니다 (유효기간: $DAYS 일)..."
openssl req -x509 -new -nodes -key "$KEY_FILE" -sha256 -days "$DAYS" -out "$PEM_FILE" -subj "$SUBJECT"
if [ $? -ne 0 ]; then
    echo "오류: PEM 인증서 생성에 실패했습니다."
    exit 1
fi

# 3. Windows 설치용 CRT 인증서 생성 (PEM과 내용은 동일, 확장자만 변경)
echo "Windows 설치용 CRT 파일을 생성합니다..."
cp "$PEM_FILE" "$CRT_FILE"
if [ $? -ne 0 ]; then
    echo "오류: CRT 파일 복사에 실패했습니다."
    exit 1
fi

# --- 완료 메시지 ---
echo
echo "=================================================="
echo "ECDSA CA 생성이 성공적으로 완료되었습니다."
echo "생성된 파일들은 '$SSL_DIR' 폴더에 저장되었습니다."
echo "  - 개인키: $(basename "$KEY_FILE")"
echo "  - PEM 인증서: $(basename "$PEM_FILE")"
echo "  - CRT 인증서: $(basename "$CRT_FILE")"
echo "=================================================="
echo "이제 '$CRT_FILE' 파일을 각 클라이언트에 배포하고"
echo "'신뢰할 수 있는 루트 인증 기관'으로 설치해야 합니다."
