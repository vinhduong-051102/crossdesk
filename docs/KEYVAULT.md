# Đồng bộ mật khẩu CrossDesk với KeyVault Client

Bản build này lưu mật khẩu truy cập IP trực tiếp (LAN) vào KeyVault Client, qua cầu nối MCP cục bộ của KeyVault (`http://127.0.0.1:47800/mcp`).

- **Máy được điều khiển (host)**
  - Lần đầu chạy: tự tạo mục `CrossDesk <địa chỉ Tailscale>` trong KeyVault. Mục này gắn `app:crossdesk.host` và `web:<địa chỉ>`.
  - Khi bạn đổi mật khẩu trong CrossDesk: tự cập nhật mục đó.
  - Khi bạn đổi mật khẩu của mục trong KeyVault: CrossDesk tự áp dụng sau tối đa `interval_sec` giây.
  - Mật khẩu phải gồm đúng 6 chữ cái hoặc chữ số. Giá trị khác bị bỏ qua.
- **Máy điều khiển (controller)**
  - Để trống ô mật khẩu khi kết nối IP trực tiếp. CrossDesk sẽ lấy mật khẩu từ KeyVault theo địa chỉ máy.

Cần KeyVault Client hỗ trợ tool `login_upsert` (nhánh `feat/crossdesk-bridge`).

## Cài đặt trên mỗi máy

1. Trong KeyVault Client, mở **Kết nối ứng dụng (MCP)** (bản cũ hơn 1.6.2: **Kết nối OpenBot**), bật cầu nối MCP và sao chép token.
2. Trong CrossDesk (1.8.2 trở lên), mở **Cài đặt** và kéo xuống nhóm **KeyVault Client**:
   - Bật **Đồng bộ mật khẩu với KeyVault Client**.
   - Dán token vào ô **Token truy cập**. Token được lưu vào kho thông tin xác thực của hệ điều hành; ô trống nghĩa là giữ token đã lưu.
   - **Cổng MCP**: mặc định 47800, phải trùng với cổng trong KeyVault Client.
   - **Lưu mật khẩu máy này vào KeyVault**: bật đồng bộ khi máy này là host.
   - **Lấy mật khẩu từ KeyVault khi kết nối**: bật tra mật khẩu khi máy này đi điều khiển.
   - Bấm **Kiểm tra kết nối**, rồi **Lưu**. Thay đổi có hiệu lực ngay, không cần khởi động lại CrossDesk.
3. Cách cũ (không cần giao diện) vẫn dùng được: tạo `keyvault.json` trong thư mục cấu hình của CrossDesk
   - Windows: `%APPDATA%\CrossDesk\keyvault.json`
   - Linux: `~/.config/CrossDesk/keyvault.json`

   ```json
   {
     "enabled": true,
     "port": 47800,
     "host_sync": true,
     "controller_fetch": true,
     "interval_sec": 300,
     "host_address": ""
   }
   ```

   - `host_address`: để trống thì CrossDesk tự lấy IP Tailscale (100.64.0.0/10) của máy.
   - `interval_sec`: chu kỳ kiểm tra KeyVault (30 giây đến 1 ngày). Hai trường này chỉ chỉnh được trong file; giao diện giữ nguyên giá trị đã có.

   Ghi token vào `keyvault.token` trong cùng thư mục rồi khởi động lại CrossDesk. Lần chạy đầu, CrossDesk chuyển token vào kho thông tin xác thực của hệ điều hành và xoá file.
4. Trên máy host, đặt mục `CrossDesk …` trong KeyVault là **Luôn cho phép**. Nếu không, mỗi lần kiểm tra KeyVault sẽ hỏi bạn.

## Giới hạn

- Không đồng bộ trước khi đăng nhập Windows: dịch vụ chạy trước khi đăng nhập không đọc được KeyVault của người dùng.
- Mỗi lần kiểm tra thêm một dòng vào nhật ký agent của KeyVault (giữ 200 dòng gần nhất).
