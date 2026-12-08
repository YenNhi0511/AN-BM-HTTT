# Lab 1 - Bắt gói tin Telnet - SSH

* Họ và tên: Trần Dương Yến Nhi

* MSSV: 1150080069

* Tên bài Lab: Lab 1: Bắt gói tin Telnet - SSH (Examining SSH & Telnet in Wireshark)

## Nội dung đã thực hiện

* Thiết lập mô hình mạng nội bộ 3 máy ảo (Server `10.0.0.1`, Client `10.0.0.2`, Attacker `10.0.0.3`) và kiểm tra kết nối `ping`

* Tạo tài khoản thực hành trên máy Server (`yennhi` / mật khẩu `1150080069`)

* Bật dịch vụ Telnet Server (`TCP/23`), thêm user vào nhóm `TelnetClients`

* Kết nối Telnet từ Client bằng PuTTY, thực hiện các lệnh cơ bản (`mkdir`, `dir`) và dùng Wireshark bắt gói tin (`tcp.port == 23`)

* Thử đổi mật khẩu dài và phức tạp hơn 10 ký tự trên Telnet rồi bắt gói kiểm tra lại

* Cài đặt và khởi động SSH Server (`TCP/22`), kết nối SSH qua PuTTY, kiểm tra Host Key Fingerprint và dùng Wireshark bắt gói tin (`tcp.port == 22`)

* Demo đăng nhập SSH không dùng mật khẩu bằng cặp khóa Ed25519 (Public-Key Authentication)

* Trả lời 11 câu hỏi thảo luận và hoàn thiện báo cáo Word kèm ảnh chụp màn hình

## Kết quả thực hiện

* Với Telnet: Wireshark bắt được toàn bộ dữ liệu truyền đi dưới dạng văn bản rõ (plaintext), lộ cả username, mật khẩu (`1150080069` lẫn mật khẩu phức tạp) và các câu lệnh đã gõ qua tính năng `Follow > TCP Stream`

* Với SSH: Wireshark chỉ thấy thông tin bắt tay ban đầu và địa chỉ IP/Port, toàn bộ nội dung đăng nhập và câu lệnh sau đó đều bị mã hóa hoàn toàn, không đọc được

* Hoàn thành file báo cáo `Lab1_CNTT_1150080069_TranDuongYenNhi-v2.docx`