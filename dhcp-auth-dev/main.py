from fastapi import FastAPI, Form, Request
from fastapi.responses import HTMLResponse, JSONResponse
import pypureomapi
import base64
import subprocess
import uvicorn

app = FastAPI()

ALLOWED_USERS = [
    "human", "admin"
]

class DHCPManager:
    def __init__(self):
        self.KEYNAME = b"omapi_key"
        self.BASE64_ENCODED_KEY = b"S9cefZHIgr7v7XvfJ3x1Pw=="
    
    def get_omapi_connection(self):
        return pypureomapi.Omapi("127.0.0.1", 7911, self.KEYNAME, self.BASE64_ENCODED_KEY)
    
    def move_to_auth_network(self, client_ip, username):
        """사용자를 인증된 네트워크(0번 대역)로 이동"""
        try:
            omapi = self.get_omapi_connection()

            client_mac = self.get_mac_by_ip(client_ip)

            # # 50번 대역에서 MAC 주소 찾기 (실제로는 클라이언트에서 받아야 함)
            # # 임시로 IP 기반으로 처리
            # auth_ip = f"192.168.0.{100 + len(username) % 50}"  # 간단한 IP 할당
            
            # 인증된 대역에 호스트 추가
            omapi.add_host_supersede_name(
                ip=auth_ip,
                mac=client_mac,  # 임시 MAC (실제로는 동적으로 받아야 함)
                name=f"auth_{username}"
            )
            
            print(f"사용자 {username}을 {auth_ip}로 이동 완료")
            return auth_ip
            
        except Exception as e:
            print(f"네트워크 이동 실패: {e}")
            return None
    
    def delete_host_by_mac(self, mac):
        try:
            omapi = self.get_omapi_connection()
            omapi.del_host("aa:bb:cc:dd:ee:ff")
            print("✅ 호스트 삭제 성공!")
        except Exception as e:
            print(f"삭제 실패: {e}")
            return None

    def get_mac_by_ip(self, client_ip):
        omapi = self.get_omapi_connection()
        try:
            host = omapi.get_host(ip=client_ip)
            return host.mac
        except Exception as e:
            print(f"IP {client_ip} 정보 조회 실패: {e}")
            return None



dhcp_manager = DHCPManager()

@app.get("/", response_class=HTMLResponse)
async def auth_page(request: Request):
    """인증 페이지"""
    client_ip = request.client.host
    return f"""
    <!DOCTYPE html>
    <html>
    <head>
        <title>학교 네트워크 인증</title>
        <meta charset="utf-8">
        <style>
            body {{ 
                font-family: Arial, sans-serif; 
                max-width: 500px; 
                margin: 100px auto; 
                padding: 20px; 
                background: #f5f5f5;
            }}
            .container {{ 
                background: white; 
                padding: 30px; 
                border-radius: 10px; 
                box-shadow: 0 0 10px rgba(0,0,0,0.1);
            }}
            input {{ 
                width: 100%; 
                padding: 10px; 
                margin: 10px 0; 
                border: 1px solid #ddd; 
                border-radius: 5px;
            }}
            button {{ 
                width: 100%; 
                padding: 12px; 
                background: #007bff; 
                color: white; 
                border: none; 
                border-radius: 5px; 
                cursor: pointer;
            }}
            button:hover {{ background: #0056b3; }}
            .info {{ color: #666; font-size: 14px; }}
        </style>
    </head>
    <body>
        <div class="container">
            <h2>학교 네트워크 인증</h2>
            <p class="info">현재 IP: {client_ip}</p>
            <p>인터넷 사용을 위해 인증이 필요합니다.</p>
            
            <form action="/login" method="post">
                <input type="text" name="username" placeholder="학번 또는 사용자 ID" required>
                <button type="submit">인증</button>
            </form>
            
            <p class="info">테스트 ID: test, student001, admin</p>
        </div>
    </body>
    </html>
    """

@app.post("/login")
async def login(username: str = Form()):
    """로그인 처리"""
    if username in ALLOWED_USERS:
        # 인증 성공 - DHCP 네트워크 변경
        new_ip = dhcp_manager.move_to_auth_network("current_ip", username)
        
        return JSONResponse({
            "success": True,
            "message": f"인증 성공! 사용자: {username}",
            "new_ip": new_ip,
            "action": "network_changed"
        })
    else:
        return JSONResponse({
            "success": False,
            "message": f"인증 실패: '{username}'는 허용되지 않은 사용자입니다."
        })

@app.get("/status")
async def status():
    """서버 상태 확인"""
    try:
        omapi = dhcp_manager.get_omapi_connection()
        return {"status": "DHCP 연결 성공", "omapi": True}
    except Exception as e:
        return {"status": f"DHCP 연결 실패: {e}", "omapi": False}

@app.get("/findbyip")
async def findbyip(ip: str):
    """ip 로 mac 찾기"""
    print(ip)
    # mac = omapi.lookup_mac()

@app.get("/delete")
async def delete_by_mac(mac: str):
    """mac 으로 삭제"""
    try:
        omapi = dhcp_manager.delete_host_by_mac(mac)
        return {"status": "삭제 성공", "omapi": True}
    except Exception as e:
        return {"status": f"삭제 실패: {e}", "omapi": False}

if __name__ == "__main__":
    print("접속 URL: http://192.168.50.224:8080")
    uvicorn.run(app, host="0.0.0.0", port=8080)






# def main():
#     """OMAPI 연결 테스트"""
#     try:
#         print("Hello from dhcp-auth!")

#         KEYNAME = b"omapi_key"
#         BASE64_ENCODED_KEY = b"S9cefZHIgr7v7XvfJ3x1Pw=="

#         # dhcp 서버연결
#         omapi = pypureomapi.Omapi(
#             "127.0.0.1", 
#             7911, 
#             KEYNAME, 
#             BASE64_ENCODED_KEY
#         )

#         print("✅ OMAPI 연결 성공!")

#         # omapi.add_host_supersede(
#         #     ip="192.168.0.200",
#         #     mac="aa:bb:cc:dd:ee:ff", 
#         #     name=b"test-authenticated-client"
#         # )
#         # print("✅ 호스트 추가 성공!")

#         # mac = omapi.lookup_mac("192.168.0.229")
#         # print(f"192.168.0.229의 MAC: {mac}")

#         # omapi.del_host("aa:bb:cc:dd:ee:ff")
#         # print("✅ 호스트 삭제 성공!")

#         return True
        
#     except Exception as e:
#         print(f"❌ OMAPI 연결 실패: {e}")
#         return False