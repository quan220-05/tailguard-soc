# TailGuard-SOC (`v1.0`)

**Distributed 24/7 Tailscale Exit-Node & Endpoint SOC with Local Fine-Tuned Vietnamese `Gemma 4 12B` Triage**

TailGuard-SOC tách biệt **Edge Detection Plane 24/7 (Intel NUC Ubuntu 24.04 làm Tailscale Exit Node)** và **GPU AI Triage Plane (Main PC Windows + RTX 5070 12GB chạy Gemma 4 12B)** qua mạng Zero-Trust **Tailscale**:

- **Luật cứng quyết định (YAML Hard Rules + MITRE ATT&CK)**: Phát hiện tức thì leo thang đặc quyền (`SUID`, `sudoers`, Windows `4720`/`4732`), mở cổng nhạy cảm (`0.0.0.0:6379/3306/3389/4444`), cổng bẫy **Canary Decoy**, lưu lượng egress qua **Tailscale Exit Node**, và brute-force; chấm điểm cố định `LOW / MEDIUM / HIGH` và lưu Ticket có dấu mốc thời gian vào **SQLite WAL**.
- **Hàng đợi bất đồng bộ chịu lỗi**: Khi Main PC tắt/ngủ, Mini PC vẫn tạo Ticket và bắn cảnh báo Telegram/Discord tức thì; khi Main PC online trở lại, AI Worker tự động kéo Ticket qua Tailscale (ưu tiên `HIGH` trước).
- **Gemma 4 12B diễn giải Raw Log Tiếng Việt**: Tóm tắt sự cố, giải mã raw log khó đọc (`auditd` hex `proctitle`, `ss`, `conntrack`, Windows Security Event), đánh giá True/False Positive và gợi ý xử lý an toàn.

---

## Cấu trúc thư mục dạng Module (`src/` Layout — PEP 621)

```text
d:\SoC Ai\
├── pyproject.toml                   # Cấu hình gói Python chuẩn & CLI entrypoint (`tailguard`)
├── run.py                           # Trình chạy nhanh không cần cài gói (`python run.py ...`)
├── configs\rules\                   # 4 bộ luật cứng YAML (15 luật gắn mã MITRE ATT&CK)
├── deploy\systemd\                  # Unit systemd khóa trần RAM (MemoryMax=250M/150M) cho Intel NUC
├── docs\                            # Tài liệu kiến trúc (ARCHITECTURE.md) & schema Fine-tune Phase 2
├── src\tailguard\
│   ├── cli.py                       # CLI hợp nhất: core | worker | agent-win | agent-linux | simulate | demo
│   ├── common\                      # Schemas Pydantic v2, Config loader, Tailscale IP & SocApiClient
│   ├── detection\                   # Decoders (auditd hex), YAML RuleEngine & Attack Simulator
│   ├── core\                        # SQLite WAL Repository, IngestService, Notifier, FastAPI & Web UI
│   ├── agents\
│   │   ├── linux\                   # Parser auth/auditd, Port Baseline, Exit-Node Conntrack, Canary Trap, FIM
│   │   └── windows\                 # Windows netstat Port Baseline & wevtutil Security/PowerShell Poller
│   └── ai\                          # Prompts chống Prompt Injection, Parser Gemma 4, LLM Client & Worker
└── tests\                           # Bộ kiểm thử đơn vị & tích hợp tách theo từng module
```

---

## Chạy nhanh trên máy cá nhân (All-in-One Live Demo)

```powershell
# Cài đặt gói dạng editable (1 lần duy nhất)
python -m pip install setuptools
python -m pip install -e . --no-build-isolation

# Khởi chạy trọn bộ: SOC Core + Dashboard (:8080) + Windows Agent + LM Studio Gemma 4 12B + AI Worker
python -m tailguard demo
```

Sau đó mở trình duyệt tại **`http://127.0.0.1:8080`** *(API Key mặc định trong `.env` demo là `tailguard-demo-2026` để bấm "Đã xử lý", "Báo giả", hoặc "⚡ Giả lập sự cố")*.

---

## Triển khai tách 2 máy qua Tailscale & Giám sát Laptop qua Exit Node (24/7 Production)

> **Hướng dẫn chi tiết từng bước (Mini PC + Main PC + Laptop Exit Node + bài test tạo Ticket thực tế)**: xem tại [`docs/TAILSCALE_SETUP_GUIDE.md`](docs/TAILSCALE_SETUP_GUIDE.md).

### 1. Trên Mini PC Ubuntu (`100.64.0.10` — Intel NUC Exit Node)
Chỉnh `.env`: `SOC_BIND_HOST=100.64.0.10`, `SOC_CORE_URL=http://100.64.0.10:8080`, `SOC_AUTO_SEED_DEMO=false`, rồi chạy:
```bash
bash deploy/systemd/deploy_nuc.sh
```

### 2. Trên Main PC Windows (`100.64.0.20` — RTX 5070 12GB)
Chỉnh `.env`: `SOC_CORE_URL=http://100.64.0.10:8080` và chạy:
```powershell
python -m tailguard worker
python -m tailguard agent-win
```

### 3. Chính sách Zero-Trust Tailscale ACL (Gợi ý)
```json
{
  "acls": [
    {
      "action": "accept",
      "src": ["100.64.0.20", "autogroup:admin"],
      "dst": ["100.64.0.10:8080"]
    }
  ]
}
```

---

## Kiểm thử (Tests)

```powershell
python -m pytest -v
```
