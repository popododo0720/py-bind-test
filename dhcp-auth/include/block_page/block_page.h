#pragma once

inline const char* block_page_html = R"(<!DOCTYPE html>
<html lang="ko">
<head>
  <meta charset="UTF-8">
  <title>사이트 접근 차단</title>
  <style>
    * {
      margin: 0;
      padding: 0;
      box-sizing: border-box;
    }

    body {
      font-family: 'Noto Sans KR', sans-serif;
      background: linear-gradient(135deg, #f5f5f5, #e0e0e0);
      padding: 20px;
      display: flex;
      align-items: center;
      justify-content: center;
      min-height: 100vh;
    }

    .container {
      width: 100%;
      max-width: 700px;
      background: #fff;
      padding: 40px;
      border-radius: 12px;
      box-shadow: 0 4px 20px rgba(0, 0, 0, 0.1);
      text-align: center;
      animation: fadeIn 0.8s ease-out;
    }

    h1 {
      color: #E74C3C;
      margin-bottom: 20px;
      font-size: 2.2em;
    }

    p {
      color: #555;
      margin-bottom: 20px;
      line-height: 1.6;
    }

    .button {
      display: inline-block;
      background-color: #3498db;
      color: #fff;
      padding: 12px 30px;
      text-decoration: none;
      border-radius: 6px;
      transition: background-color 0.3s ease;
      font-size: 1em;
    }

    .button:hover {
      background-color: #2980b9;
    }

    @keyframes fadeIn {
      from {
        opacity: 0;
        transform: translateY(20px);
      }
      to {
        opacity: 1;
        transform: translateY(0);
      }
    }
  </style>
</head>
<body>
  <div class="container">
    <h1>접속이 차단되었습니다</h1>
    <p>정책을 위반하여 요청하신 사이트에 대한 접속이 차단되었습니다.</p>
    <p>더 자세한 사항은 네트워크 관리자에게 문의해주세요.</p>
  </div>
</body>
</html>)";
