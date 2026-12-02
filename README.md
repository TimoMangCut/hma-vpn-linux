# hma-cli

Ứng dụng CLI & GTK GUI cho **HMA VPN (OpenVPN)** trên Linux, tự động pin kết nối VPN qua đường mạng ngoài (USB Wi-Fi `wlx*` / iPhone 4G `enx*`) và tự ngắt nếu chuyển về card mạng nội bộ.

## Yêu cầu

- `python3`, `openvpn`, `python3-gi`, `gir1.2-gtk-4.0` (hoặc `libadwaita`).

## Cài đặt

```bash
chmod +x install.sh
./install.sh
```

Mở ứng dụng **HMA VPN** từ launcher hoặc chạy `python3 ~/hma-cli/hma_gui.py`, sau đó đăng nhập bằng tài khoản HMA của bạn (session & cấu hình `.ovpn` sẽ được lưu cục bộ tại `~/.config/hma-cli/`, **không** nằm trong repo này).
