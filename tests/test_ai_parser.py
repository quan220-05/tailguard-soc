from __future__ import annotations

from tailguard.ai.parser import parse_ai_json_response


def test_parse_plain_json_vietnamese() -> None:
    raw = """{
      "summary_vi": "Phát hiện lệnh chmod +s /bin/bash nâng quyền SUID trên Mini PC.",
      "log_explanation_vi": "Chuỗi hex proctitle giải mã ra chmod +s /bin/bash với euid=0.",
      "risk_assessment_vi": "True Positive — dấu hiệu leo thang đặc quyền T1548.001.",
      "recommended_actions": ["Chạy sudo chmod u-s /bin/bash", "Kiểm tra phiên đăng nhập uid 1001"]
    }"""
    res = parse_ai_json_response(raw)
    assert "chmod +s /bin/bash" in res.summary_vi
    assert len(res.recommended_actions) == 2


def test_parse_gemma4_thought_tags_and_markdown_fence() -> None:
    raw = """<|thought|>
    Analyze auditd syscall=268 and hex proctitle.
    <|end_thought|>
    ```json
    {
      "summary_vi": "Cổng Redis 6379 đang mở ra 0.0.0.0.",
      "log_explanation_vi": "Tiến trình redis-server lắng nghe trên mọi card mạng 0.0.0.0:6379.",
      "risk_assessment_vi": "Nguy cơ lộ dữ liệu nếu mạng LAN có thiết bị bị xâm nhập.",
      "recommended_actions": ["Đổi bind 127.0.0.1 trong redis.conf"],
    }
    ```"""
    res = parse_ai_json_response(raw)
    assert "6379" in res.summary_vi
    assert len(res.recommended_actions) == 1


def test_parse_think_tags_with_surrounding_text() -> None:
    raw = """<think>Checking Windows Event ID 4732...</think>
    Dưới đây là kết quả:
    {"summary_vi": "Tài khoản temp_support vừa được thêm vào nhóm Administrators.",
     "log_explanation_vi": "Windows Security EventID 4732 ghi nhận thêm thành viên vào nhóm quản trị cục bộ.",
     "risk_assessment_vi": "Cần xác minh gấp vì liên quan quyền Admin (T1098).",
     "recommended_actions": ["Xác minh với quản trị viên", "Gỡ temp_support khỏi Administrators nếu trái phép"]}"""
    res = parse_ai_json_response(raw)
    assert "temp_support" in res.summary_vi
    assert len(res.recommended_actions) == 2
