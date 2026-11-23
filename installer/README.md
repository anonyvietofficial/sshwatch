# SSHWATCH: bộ cài cho nhiều VPS

Bộ cài dashboard tấn công realtime + SSH honeypot + Explorer kho lưu trữ vĩnh viễn, gói trong **một file**:
`dist/sshwatch-setup.sh` (~150 KB, có kiểm tra checksum).

| Hệ điều hành | Trạng thái |
|---|---|
| Ubuntu 20.04 / 22.04 / 24.04 / 26.04 | ✅ đã kiểm thử trọn vòng |
| Debian 13 | ✅ đã kiểm thử trọn vòng |
| Debian 11 / 12 | hỗ trợ (cùng cơ chế với các bản đã kiểm thử; Debian 11 dùng môi trường Python riêng như Ubuntu 20.04) |
| Ubuntu 18.04, Debian 10, CentOS/AlmaLinux/Rocky | ❌ không hỗ trợ (Python < 3.8 hoặc không phải Debian/Ubuntu) |
| VPS dạng container (OpenVZ/LXC không có systemd) | ❌ cần systemd |

Kiến trúc: x86_64 và ARM64 (Oracle Ampere, Raspberry Pi 64-bit).

## Cài đặt

Cách 1, một dòng:
```bash
curl -fsSL https://raw.githubusercontent.com/anonyvietofficial/sshwatch/main/installer/dist/sshwatch-setup.sh | sudo bash -s -- --brand "AnonyViet"
```

Cách 2, tải file về rồi chạy:
```bash
curl -fsSLO https://raw.githubusercontent.com/anonyvietofficial/sshwatch/main/installer/dist/sshwatch-setup.sh
sudo bash sshwatch-setup.sh --brand "AnonyViet"
```

Bộ cài làm lần lượt:

1. Chờ apt nếu VPS mới đang tự cập nhật, rồi cài gói cần thiết.
   Nếu asyncssh của hệ điều hành quá cũ (Ubuntu 20.04, Debian 11), bộ cài tự tạo môi trường Python riêng
   ở `/opt/sshwatch/venv`. Bước này cần truy cập được pypi.org.
2. Tải GeoIP DB-IP Lite, tự cập nhật hằng tuần bằng systemd timer.
3. Chạy dashboard ở `127.0.0.1:8787` trong sandbox systemd (nếu cổng bận thì tự chọn cổng kế tiếp)
   và honeypot ở cổng 2222.
4. **Chuyển SSH thật khỏi cổng 22 theo 2 bước an toàn:**
   - Bước 1: SSH thật nghe **cả 22 và 52022**. Firewall (ufw / firewalld / iptables) mở 52022.
   - Bộ cài dừng lại, yêu cầu bạn mở terminal MỚI và đăng nhập thử `ssh -p 52022 ...`.
   - Chỉ khi bạn gõ `yes`: SSH thật rời cổng 22, honeypot nhận cổng 22.
     Nếu bước này lỗi giữa chừng, cấu hình sshd được tự khôi phục như cũ.
   - Không gõ `yes` (hoặc chạy `--yes`): cổng 22 vẫn là SSH thật, honeypot chỉ ở 2222.
     Làm bước 2 sau bằng: `sudo bash /opt/sshwatch/install.sh --finish-ssh-move`
5. Bật ghi log quét cổng: rule nftables **chỉ ghi log, không chặn**. Danh sách cổng mở tự cập nhật mỗi 5 phút.

> Nếu nhà cung cấp có firewall riêng (AWS Security Group, GCP, Oracle, Azure, Hetzner, Vultr, Contabo…),
> hãy mở TCP 52022 ở đó **trước** khi trả lời `yes`.

## Tuỳ chọn

| Tuỳ chọn | Ý nghĩa |
|---|---|
| `--ssh-port N` | cổng SSH thật (mặc định 52022) |
| `--honeypot-ports "22 2222"` | cổng honeypot |
| `--admin-ip IP` | IP của bạn: không bao giờ bị ghi (mặc định: IP đang SSH vào; dùng nhiều lần được) |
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

## Khi gặp lỗi

| Hiện tượng | Cách xử lý |
|---|---|
| `pip could not download asyncssh` | VPS không ra được pypi.org: kiểm tra DNS/firewall chiều ra, rồi chạy lại |
| `systemd is not running here` | VPS dạng container (OpenVZ/LXC): không hỗ trợ |
| `apt is still busy after 10 minutes` | VPS đang cài cập nhật lớn: đợi xong rồi chạy lại |
| Không đăng nhập được cổng 52022 | mở cổng ở firewall của nhà cung cấp; cổng 22 vẫn mở nếu bạn chưa gõ `yes` |
| Lỡ bị khoá ngoài | dùng console web (VNC) của nhà cung cấp: `rm /etc/ssh/sshd_config.d/05-sshwatch-port.conf && systemctl restart ssh` |
| Dashboard / honeypot không chạy | `journalctl -u sshwatch -n 50` hoặc `journalctl -u sshpot -n 50` |

## Build lại sau khi sửa code

```bash
bash build.sh        # lấy code từ ../server, tạo dist/sshwatch-setup.sh
```

Bộ test dùng khi phát triển nằm trong `tests/`:
- `matrix_test.sh`: cài, tấn công, chuyển cổng, nâng cấp, gỡ trên một máy sạch.
- `parsers_test.py`: parser log với cả 2 định dạng syslog.
- `crypt_fallback.py`: đường dự phòng libcrypt cho Python 3.13+.
