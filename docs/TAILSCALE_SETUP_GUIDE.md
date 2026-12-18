# Hướng dẫn Kết nối Mini PC — Main PC — Laptop (Exit Node) qua Tailscale

Tài liệu này hướng dẫn từng bước cách triển khai **TailGuard-SOC** chạy thực tế 24/7 trên 3 thiết bị trong cùng mạng **Tailscale**:
1. **Mini PC (Ubuntu 24.04 — Intel NUC)**: Chạy 24/7 làm **Tailscale Exit Node**, **SOC Core (DB Ticket + Web Dashboard)**, và **Linux/Exit-Node Passive Sensor**.
2. **Main PC (Windows — RTX 5070 12GB)**: Chạy **Local Gemma 4 12B AI Worker** (tự động kéo Ticket từ Mini PC qua Tailscale để dịch & giải thích Raw Log sang Tiếng Việt) + **Windows Endpoint Agent**.
3. **Laptop cá nhân (hoặc điện thoại trong Tailscale)**: Chỉ cần chọn **Exit Node là Mini PC (NUC)** — toàn bộ lưu lượng kết nối ra mạng ngoài đi qua NUC sẽ tự động được phát hiện, gắn đúng tên thiết bị (`<tên-laptop> -> <tên-nuc>`) và **hiện chung trên bảng Ticket của SOC Dashboard** mà không cần cài thêm phần mềm gì lên Laptop!

---

## Kiến trúc luồng dữ liệu & Cơ chế Ticket chung

```text
[Laptop trong Tailscale]
  (Bật "Use exit node" -> NUC)
         │  Lưu lượng ra Internet đi qua hầm WireGuard tailscale0
         ▼
┌────────────────────────────────────────────────────────────────────────┐
│ MINI PC — Ubuntu 24.04 Intel NUC (<IP_TAILSCALE_MINI_PC>:8080) — 24/7  │
│ 1. Linux Kernel NAT (MASQUERADE) định tuyến gói tin của Laptop ra WAN  │
│ 2. tailguard-sensor đọc Netlink conntrack (`conntrack -L`) +           │
│    `tailscale status --json` -> nhận diện đúng tên Laptop              │
│ 3. Luật cứng YAML tự phân loại Ticket chung vào SQLite WAL:            │
│    • LOW    (NET-EXIT-003): Phiên kết nối Internet (gom gọn mỗi 30p)   │
│    • MEDIUM (NET-EXIT-002): Ra cổng quản trị/DB WAN (22, 3389, 3306…)  │
│    • HIGH   (NET-EXIT-001): Ra cổng C2/Backdoor (4444, 1337, 23, 445…) │
│    • MEDIUM (NET-SCAN-001): Quét >= 6 cổng cùng 1 IP đích trong 60s    │
└───────────────────────────────┬────────────────────────────────────────┘
                                │ Tailscale WireGuard (X-SOC-API-Key + ACL)
                                ▼
┌────────────────────────────────────────────────────────────────────────┐
│ MAIN PC — Windows + RTX 5070 12GB (<IP_TAILSCALE_MAIN_PC>)             │
│ • `tailguard worker`: Kéo Ticket PENDING -> gọi Gemma 4 12B -> gửi lại │
│   bản tóm tắt & giải thích Tiếng Việt về Mini PC                       │
│ • `tailguard agent-win`: Giám sát mở cổng & Event Log của Main PC      │
└────────────────────────────────────────────────────────────────────────┘
```

> **Lưu ý về độ bền khi Main PC tắt/ngủ**: Mini PC luôn tự tạo Ticket và phân mức `LOW / MEDIUM / HIGH` tức thì (kèm bắn Telegram/Discord nếu có cấu hình). Khi Main PC bật lại, AI Worker tự động kéo toàn bộ Ticket `PENDING` về phân tích bằng Gemma 4 12B mà không mất dữ liệu.

---

## Phần 1: Thiết lập trên Mini PC (Ubuntu 24.04 — Intel NUC)

### Bước 1.1: Kiểm tra IP Forwarding & Quảng bá Exit Node
Chạy trên terminal của Mini PC Ubuntu:

```bash
# 1. Bật IPv4 & IPv6 forwarding cho Tailscale Exit Node
echo 'net.ipv4.ip_forward = 1' | sudo tee -a /etc/sysctl.d/99-tailscale.conf
echo 'net.ipv6.conf.all.forwarding = 1' | sudo tee -a /etc/sysctl.d/99-tailscale.conf
sudo sysctl -p /etc/sysctl.d/99-tailscale.conf

# 2. Quảng bá Mini PC làm Exit Node
sudo tailscale set --advertise-exit-node

# 3. Lấy địa chỉ IP Tailscale IPv4 của Mini PC (ghi lại để dùng ở Phần 2)
tailscale ip -4
```

*(Vào **Tailscale Admin Console** $\rightarrow$ mục **Machines** $\rightarrow$ bấm `...` ở máy Mini PC $\rightarrow$ **Edit route settings** $\rightarrow$ bật **Use as exit node** nếu chưa bật).*

### Bước 1.2: Tải mã nguồn & Cài đặt công cụ theo dõi lưu lượng
Trên Ubuntu 24.04 với nhân Linux 6.x/7.0, tệp `/proc/net/nf_conntrack` cũ đã bị tắt mặc định nên cần gói `conntrack` (nhẹ ~35 KB) để đọc bảng kết nối qua Netlink, cùng `auditd` cho theo dõi leo thang đặc quyền:

```bash
sudo apt-get update
sudo apt-get install -y git python3-venv python3-pip conntrack auditd

sudo git clone https://github.com/quan220-05/tailguard-soc.git /opt/tailguard-soc
sudo chown -R $USER:$USER /opt/tailguard-soc
cd /opt/tailguard-soc
```

### Bước 1.3: Tạo file `.env` gắn chặt vào IP Tailscale của Mini PC
Tạo khóa bí mật `SOC_API_KEY` ngẫu nhiên (ghi lại để nhập giống hệt trên Main PC):

```bash
TS_IP=$(tailscale ip -4 | head -n 1)
API_SECRET=$(openssl rand -hex 24)
echo "Mini PC Tailscale IP : ${TS_IP}"
echo "SOC_API_KEY          : ${API_SECRET}"

cat > /opt/tailguard-soc/.env <<EOF
SOC_BIND_HOST=${TS_IP}
SOC_BIND_PORT=8080
SOC_API_KEY=${API_SECRET}
SOC_DB_PATH=data/tailguard_soc.db
SOC_RULES_DIR=configs/rules
SOC_RETENTION_DAYS=30
SOC_AUTO_SEED_DEMO=false

SOC_CORE_URL=http://${TS_IP}:8080

# Tùy chọn nhận cảnh báo tức thì khi có Ticket HIGH (để trống nếu chưa dùng)
TELEGRAM_BOT_TOKEN=
TELEGRAM_CHAT_ID=
DISCORD_WEBHOOK_URL=
ALERT_MIN_SEVERITY=HIGH

# Cổng bẫy Canary trên Mini PC
ENABLE_CANARY_PORTS=true
CANARY_PORTS=2323,16379
EOF
```

### Bước 1.4: Khởi chạy 24/7 bằng `systemd` (khóa trần RAM bảo vệ NUC)
```bash
cd /opt/tailguard-soc
bash deploy/systemd/deploy_nuc.sh
```

Script trên tự động cài hai dịch vụ chạy 24/7 cùng hệ điều hành:
* `tailguard-core.service` (`MemoryMax=250M`): API nhận log, SQLite WAL, Web Dashboard.
* `tailguard-sensor.service` (`MemoryMax=150M`): Giám sát `auth.log`, `auditd`, Port Baseline, Canary Ports và lưu lượng Exit Node (`conntrack -L`).

Kiểm tra nhanh log hoạt động:
```bash
sudo journalctl -u tailguard-core -u tailguard-sensor -n 30 --no-pager
```

### Bước 1.5: (Khuyên dùng) Khóa tường lửa UFW chỉ cho phép cổng 8080 từ Tailscale
```bash
sudo ufw allow in on tailscale0 to any port 8080 proto tcp
sudo ufw deny 8080/tcp
```

---

## Phần 2: Thiết lập trên Main PC (Windows — RTX 5070 12GB)

### Bước 2.1: Trỏ `.env` trên Main PC về Mini PC qua Tailscale
Mở file `d:\SoC Ai\.env` trên Main PC và thay `<IP_TAILSCALE_MINI_PC>` cùng `<SOC_API_KEY_TU_MINI_PC>` bằng giá trị lấy được ở Bước 1.3:

```env
SOC_CORE_URL=http://<IP_TAILSCALE_MINI_PC>:8080
SOC_API_KEY=<SOC_API_KEY_TU_MINI_PC>

LLM_BASE_URL=http://127.0.0.1:1234/v1
LLM_MODEL=gemma-4-12b-qat-quantv3
LLM_TIMEOUT_SECONDS=120
```

### Bước 2.2: Bật LM Studio (`Gemma 4 12B`) và chạy AI Worker + Windows Agent
Mở PowerShell tại `d:\SoC Ai`:

```powershell
# 1. Khởi động LM Studio API & nạp Gemma 4 12B (context 4096 ~ 6.9 GiB VRAM)
lms server start --port 1234
lms load gemma-4-12b-qat-quantv3 --context-length 4096 -y

# 2. Chạy AI Worker kéo Ticket từ Mini PC qua Tailscale về phân tích Tiếng Việt
python -m tailguard worker
```

Mở thêm một cửa sổ PowerShell thứ 2 *(khuyên chọn Run as Administrator nếu muốn đọc thêm Windows Security Event Log 4625/4720/4732)* để giám sát luôn Main PC:

```powershell
python -m tailguard agent-win
```

Mở trình duyệt trên Main PC (hoặc Laptop) tại **`http://<IP_TAILSCALE_MINI_PC>:8080`**:
Bạn sẽ thấy đủ 3 chấm xanh Online trên thanh trên cùng:
* `soc-core (<IP_TAILSCALE_MINI_PC>)`
* `nuc-linux-sensor (<IP_TAILSCALE_MINI_PC>)`
* `main-pc-gemma4-worker (<IP_TAILSCALE_MAIN_PC>)` và `win-main-agent (<IP_TAILSCALE_MAIN_PC>)`

---

## Phần 3: Kết nối Laptop qua Exit Node NUC & Xem Ticket chung

### Bước 3.1: Bật Exit Node trên Laptop
Trên Laptop đã đăng nhập cùng tài khoản Tailscale:
* **Cách 1 (Giao diện)**: Bấm biểu tượng Tailscale ở góc khay hệ thống $\rightarrow$ **Exit Nodes** $\rightarrow$ chọn tên máy **Mini PC (NUC)** *(bật thêm **Allow Local Network Access** nếu cần dùng máy in/NAS trong mạng Wi-Fi hiện tại)*.
* **Cách 2 (Dòng lệnh)**:
  ```powershell
  tailscale set --exit-node=<IP_TAILSCALE_MINI_PC> --exit-node-allow-lan-access=true
  ```

### Bước 3.2: 3 bài kiểm tra thực tế từ Laptop để thấy Ticket hiện ngay trên Dashboard chung

Mở Dashboard tại **`http://<IP_TAILSCALE_MINI_PC>:8080`** và thực hiện lần lượt từ Laptop:

1. **Test 1 — Kết nối mạng ngoài thông thường (Sinh Ticket phiên `LOW` — `NET-EXIT-003`)**:
   * Trên Laptop, mở trình duyệt vào `https://ifconfig.me` (hoặc truy cập bất kỳ trang web nào).
   * Trong vòng **5–10 giây**, Dashboard sẽ xuất hiện **1 Ticket mức `LOW`** với:
     * Cột **Máy / OS**: `<tên-laptop> -> <tên-nuc>` (`network`)
     * Luật: `NET-EXIT-003 — Tailscale Peer External Internet Session via Exit Node`
     * Cơ chế gom nhóm 30 phút: mọi kết nối web tiếp theo từ Laptop sẽ tự cộng dồn vào cột `SL` (Event Count) của chính Ticket này thay vì tạo hàng trăm Ticket rác.
     * `Gemma 4 12B` trên Main PC tự động kéo về và tóm tắt bằng Tiếng Việt xem thiết bị nào đang đi Internet qua NUC.

2. **Test 2 — Kết nối cổng quản trị / DB ra mạng ngoài (Sinh Ticket `MEDIUM` — `NET-EXIT-002`)**:
   * Trên PowerShell của Laptop chạy lệnh kiểm tra kết nối TCP tới cổng 22 (SSH) hoặc 3306 (MySQL):
     ```powershell
     Test-NetConnection portquiz.net -Port 22
     ```
   * Dashboard lập tức sinh Ticket riêng mức **`MEDIUM` (`NET-EXIT-002`)** gắn nhãn `<tên-laptop> -> <tên-nuc>`.

3. **Test 3 — Kết nối cổng Backdoor / Reverse Shell nhạy cảm (Sinh Ticket `HIGH` — `NET-EXIT-001`)**:
   * Trên PowerShell của Laptop chạy lệnh kiểm tra vô hại tới cổng `4444`:
     ```powershell
     Test-NetConnection portquiz.net -Port 4444
     ```
   * Dashboard nổ ngay Ticket mức **`HIGH` (`NET-EXIT-001`)**, ưu tiên đẩy lên đầu hàng đợi để `Gemma 4 12B` trên Main PC phân tích Tiếng Việt trước và bắn cảnh báo Telegram/Discord (nếu có).

---

## Phần 4: Khóa quyền Zero-Trust bằng Tailscale ACL & Xử lý sự cố

### 4.1. Gợi ý Tailscale ACL (Admin Console $\rightarrow$ Access Controls)
```json
{
  "acls": [
    {
      "action": "accept",
      "src": ["autogroup:member"],
      "dst": ["autogroup:internet:*"]
    },
    {
      "action": "accept",
      "src": ["<IP_TAILSCALE_MAIN_PC>", "autogroup:admin"],
      "dst": ["<IP_TAILSCALE_MINI_PC>:8080"]
    }
  ]
}
```

### 4.2. Xử lý sự cố thường gặp (Troubleshooting)

| Triệu chứng | Nguyên nhân thường gặp | Cách khắc phục |
| :--- | :--- | :--- |
| Laptop bật Exit Node nhưng không có Ticket `NET-EXIT-*` | Mini PC thiếu gói `conntrack` hoặc service không có quyền đọc Netlink `conntrack -L` | Chạy `sudo apt install -y conntrack` và kiểm tra thử bằng `sudo conntrack -L \| grep 100.` trên Mini PC. Đảm bảo `tailguard-sensor.service` chạy bằng `root` (mặc định systemd unit không đặt `User=`). |
| Main PC báo lỗi `401 Invalid or missing X-SOC-API-Key` | `SOC_API_KEY` giữa Mini PC và Main PC không khớp | So sánh lại đúng chuỗi `SOC_API_KEY` trong `/opt/tailguard-soc/.env` (NUC) và `d:\SoC Ai\.env` (Main PC). |
| Main PC không kết nối được `http://<IP_MINI_PC>:8080` | `SOC_BIND_HOST` trên NUC vẫn để `127.0.0.1` hoặc UFW chặn cổng 8080 | Sửa `SOC_BIND_HOST=<IP_TAILSCALE_MINI_PC>` trong `.env` trên NUC rồi `sudo systemctl restart tailguard-core`. |
| Laptop bật Exit Node nhưng không vào được mạng | Chưa bật `ip_forward=1` hoặc chưa Approve Exit Node trên Tailscale Admin | Chạy lại Bước 1.1 và kiểm tra `sysctl net.ipv4.ip_forward` phải trả về `= 1`. |
