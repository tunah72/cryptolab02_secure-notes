# Secure Notes Lab

Ứng dụng C++17 đơn tệp `main.cpp` có thể chạy như HTTP server hoặc CLI client để quản lý ghi chú bảo mật với:

- Mã hoá AES-256-GCM phía client cho mọi tệp tải lên.
- Xác thực người dùng với PBKDF2-HMAC-SHA256 + JWT HS256.
- Chia sẻ đầu-cuối qua X25519 + HKDF, server chỉ chuyển ciphertext.
- Liên kết truy cập tạm thời với HMAC token, `expires_at`, và giới hạn lượt xem.

## 1. Chuẩn bị & Build

1. Cài OpenSSL headers & libs:
   - macOS (Homebrew): `brew install openssl@3`
   - Ubuntu/Debian: `sudo apt install build-essential libssl-dev`
2. Biên dịch:

```sh
g++ -std=c++17 main.cpp \
    -I$(brew --prefix openssl@3)/include \
    -L$(brew --prefix openssl@3)/lib \
    -lcrypto -lpthread \
    -o secure_notes
```

> Điều chỉnh đường dẫn `-I/-L` theo hệ thống của bạn; có thể cần thêm `-lssl` trên một số distro.

## 2. Chạy Server

```sh
./secure_notes --server [host] [port]
```

- Mặc định host `127.0.0.1`, port `8080`. Ví dụ: `./secure_notes --server 0.0.0.0 9000`.
- Server lưu toàn bộ dữ liệu trong RAM, restart sẽ xoá sạch người dùng/ghi chú/liên kết.
- API nội bộ, không có TLS; chỉ dùng cho mục đích học tập trong môi trường tin cậy.

## 3. Chạy Client CLI

```sh
./secure_notes --client
```

1. Nhập host/port khớp với server.
2. Menu thao tác:
   1. **Register** – tạo tài khoản, sinh cặp khoá X25519, lưu vào `client_state_<username>.txt`. File này chứa private key, JWT, và key từng ghi chú (ở dạng hex) ⇒ cần bảo mật.
   2. **Login** – đăng nhập, tải JWT, nạp lại state đã lưu.
   3. **Upload encrypted note** – chọn đường dẫn tệp; client mã hoá AES-256-GCM (khóa ngẫu nhiên mỗi ghi chú), chỉ upload ciphertext/IV/tag lên server. Khóa AES được lưu local.
   4. **List notes** – liệt kê note ID, tên file, kích thước, thời gian tạo của tài khoản.
   5. **Download note** – nhập note ID, client tải ciphertext và giải mã (cần khoá trong state), lưu `<filename>.decrypted`.
   6. **Share note (create link)** – chọn note ID & người nhận; client lấy public key người nhận, thực hiện Diffie-Hellman, bọc key ghi chú với AES-GCM, đặt `expires_at` + `max_views`, và nhận URL `/shared/<token>`.
   7. **Fetch shared note** – người nhận (đăng nhập trên thiết bị có private key) nhập URL/token, client tải metadata, unwrap key, giải mã và lưu `<filename>.shared`.
   8. **Delete note** – xoá ghi chú khỏi server, đồng thời xoá khoá AES tương ứng trong state.
   9. **Revoke share link** – nhập token/URL để huỷ liên kết đã tạo (không còn tải được).
   0. Thoát.

## 4. Quy trình mẫu

1. Mở terminal A chạy server: `./secure_notes --server 127.0.0.1 8080`.
2. Terminal B chạy client:
   - Chọn `1` để đăng ký `alice`.
   - Chọn `2` đăng nhập `alice`.
   - Chọn `3` tải lên `report.pdf`; ghi nhớ note ID trả về.
   - Chọn `6`, nhập note ID và người nhận `bob`, đặt thời gian hết hạn/lượt xem ⇒ nhận URL chia sẻ.
3. Terminal C (hoặc cùng client) đăng ký/log in `bob`, chọn `7`, nhập URL để giải mã và mở `report.pdf.shared`.

## 5. Lưu ý Bảo mật

- `client_state_<username>.txt` chứa private key và khóa ghi chú ở dạng plaintext; không chia sẻ file này.
- Không có TLS; nên đặt reverse proxy HTTPS hay chạy trong mạng nội bộ tin cậy.
- Server không lưu khoá giải mã ⇒ mất file state ở client đồng nghĩa không thể giải mã ghi chú cũ.

## 6. Khắc phục sự cố

- Lỗi `openssl/bio.h not found`: kiểm tra lại biến `-I/-L` và cài `libssl-dev`.
- Client báo `connect failed`: đảm bảo server chạy và host/port đúng.
- Khi fetch shared note hiện dữ liệu nhị phân (ví dụ `%PDF`), đó là plaintext đã giải mã; mở file `.shared` bằng ứng dụng tương ứng, rename theo định dạng tương ứng.
Ví dụ: Lab01.pdf.shared -> Lab01.pdf để mở Plaintext

Chúc bạn thực hành vui vẻ!
