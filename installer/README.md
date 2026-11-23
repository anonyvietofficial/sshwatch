# SSHWATCH: bộ cài cho nhiều VPS

Bộ cài dashboard tấn công realtime + SSH honeypot + Explorer kho lưu trữ vĩnh viễn, gói trong **một file**:
`dist/sshwatch-setup.sh` (~150 KB, có kiểm tra checksum).

Hỗ trợ: Debian / Ubuntu có systemd (đã thử trên Ubuntu 24.04; code có đường dự phòng cho Python 3.13+).

## Cài trên một VPS mới

```bash
scp -P 22 dist/sshwatch-setup.sh root@VPS:/root/
ssh root@VPS
bash sshwatch-setup.sh --brand "AnonyViet"
```

Bộ cài làm lần lượt:

1. Cài gói (python3-asyncssh, python3-maxminddb, nftables, rsyslog…), tải GeoIP DB-IP Lite.
2. Chạy dashboard ở `127.0.0.1:8787` (sandbox systemd) và honeypot ở cổng 2222.
3. **Chuyển SSH thật khỏi cổng 22 theo 2 bước an toàn:**
   - Bước 1: SSH thật nghe **cả 22 và 52022**, firewall (ufw/firewalld) mở 52022.
   - Bộ cài dừng lại, yêu cầu bạn mở terminal MỚI và đăng nhập thử `ssh -p 52022 ...`.
   - Chỉ khi bạn gõ `yes`: SSH thật rời cổng 22, honeypot nhận cổng 22.
     Nếu bước này lỗi giữa chừng, cấu hình sshd được tự khôi phục như cũ.
   - Không gõ `yes` (hoặc chạy `--yes`): cổng 22 vẫn là SSH thật, honeypot chỉ ở 2222.
     Làm bước 2 sau bằng: `sudo /opt/sshwatch/install.sh --finish-ssh-move`
4. Bật ghi log quét cổng: rule nftables **chỉ ghi log, không chặn**. Danh sách cổng mở được tự cập nhật mỗi 5 phút.

> Nếu nhà cung cấp có firewall riêng (AWS Security Group, GCP, Oracle, Azure, Hetzner, Vultr…),
> hãy mở TCP 52022 ở đó **trước** khi trả lời `yes`.

## Tuỳ chọn

| Tuỳ chọn | Ý nghĩa |
|---|---|
| `--ssh-port N` | cổng SSH thật (mặc định 52022) |
| `--honeypot-ports "22 2222"` | cổng honeypot |
| `--admin-ip IP` | IP của bạn: không bao giờ bị ghi (mặc định: IP đang SSH vào) |
| `--brand NAME` | tên hiển thị trên dashboard |
| `--listen HOST:PORT` | địa chỉ dashboard (mặc định 127.0.0.1:8787) |
| `--web-logs "GLOB…"` | log web cần theo dõi (mặc định: CyberPanel, nginx, apache) |
| `--no-scan` | tắt ghi log quét cổng |
| `--fail2ban-port` | trỏ jail `[sshd]` của fail2ban sang cổng SSH mới |
| `--yes` | không hỏi; **không** lấy cổng 22 trừ khi thêm `--take-port-22` |
| `--status` | báo cáo tình trạng |
| `--uninstall [--purge]` | gỡ: trả cổng 22 lại cho SSH thật; `--purge` xoá cả database, log |

Chạy lại bộ cài = **nâng cấp**: giữ database, giữ `/etc/sshwatch/sshwatch.env`, không đụng sshd nếu đã chuyển xong.

## Sau khi cài

- Cấu hình: `/etc/sshwatch/sshwatch.env` (Telegram, AbuseIPDB, brand, IP admin…), sửa xong: `systemctl restart sshwatch`.
- Công khai dashboard: đặt reverse proxy tới `127.0.0.1:8787`. Có sẵn mẫu trong `/opt/sshwatch/examples/`
  (nginx, Caddy, OpenLiteSpeed/CyberPanel).
- Xem nhanh không cần proxy: `ssh -p 52022 -L 8787:127.0.0.1:8787 root@VPS`, rồi mở http://localhost:8787

## Build lại sau khi sửa code

```bash
bash build.sh        # lấy code từ ../server, tạo dist/sshwatch-setup.sh
```

Bộ test dùng khi phát triển nằm trong `tests/`:
- `attack_ns.sh`: giả lập kẻ tấn công từ một network namespace riêng.
- `lifecycle.sh`: chạy cả vòng nâng cấp, gỡ, purge.
- `crypt_fallback.py`: kiểm tra đường dự phòng libcrypt.
