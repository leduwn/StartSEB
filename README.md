# StartSEB

StartSEB là ứng dụng Windows viết bằng Rust và Win32 để chuẩn bị máy thi CMCU rồi mở cấu hình kỳ thi bằng Safe Exam Browser (SEB) `3.10.1.864`. Giao diện hiển thị tiến độ kiểm tra và hướng dẫn thử lại khi có lỗi.

## Tính năng

- Tìm tệp cấu hình `.seb` và đọc các thiết lập để kiểm tra môi trường. Khi khởi chạy, StartSEB chuyển tệp gốc cho SEB.
- Kiểm tra phiên bản SEB, dịch vụ và các thành phần phụ thuộc. Khi cần, ứng dụng có thể gỡ bản cũ, chạy bộ cài đúng phiên bản hoặc sửa liên kết tệp `.seb`.
- Kiểm tra màn hình, mạng, đồng hồ hệ thống, quyền camera và microphone. Luồng tự động có thể điều chỉnh các thiết lập tương ứng và hỗ trợ chuẩn bị bộ gõ tiếng Việt.
- Đóng các ứng dụng hoặc dừng dịch vụ xung đột trước khi mở SEB. Sau khi SEB thoát, StartSEB thử khôi phục các dịch vụ nền đã dừng.

## Chuẩn bị và sử dụng

1. Nhận tệp `CMCU_VER4.2.seb` và hướng dẫn kỳ thi từ đơn vị tổ chức. Lấy bộ cài `SEB_3.10.1.864_SetupBundle.exe` từ bản phát hành chính thức. [Safe Exam Browser 3.10.1](https://github.com/SafeExamBrowser/seb-win-refactoring/releases/tag/v3.10.1)
2. Nếu nhận bộ phân phối dạng ZIP, giải nén toàn bộ. Đặt tệp thực thi StartSEB và các tệp kỳ thi theo cấu trúc dưới đây.
3. Lưu công việc đang mở trước khi chạy `StartSEB.exe`. Luồng tự động yêu cầu quyền quản trị và có thể đóng ứng dụng đang chạy. Theo dõi tiến độ trong cửa sổ StartSEB cho đến khi SEB mở.

```text
Thu_Muc_Thi_CMCU/
├── StartSEB.exe
└── SEB_VER4.2/
    ├── CMCU_VER4.2.seb
    └── SEB_3.10.1.864_SetupBundle.exe
```

## Lệnh hỗ trợ kỹ thuật

| Lệnh | Tác dụng |
| --- | --- |
| `.\StartSEB.exe --diagnose` | Kiểm tra và ghi `StartSEB_Diagnose.txt` trong thư mục hiện tại. Chế độ này chỉ chẩn đoán và có kiểm tra kết nối HTTPS. |
| `.\StartSEB.exe --restore-services` | Khôi phục các dịch vụ nền mà ứng dụng hỗ trợ. Windows có thể hiện yêu cầu cấp quyền quản trị. |
| `.\StartSEB.exe --config ".\Exam.seb" --installer ".\SEB_SetupBundle.exe"` | Chọn tệp cấu hình và bộ cài theo đường dẫn chỉ định. |

## Biên dịch từ mã nguồn

Dùng Windows, Rust stable với toolchain MSVC, Visual Studio Build Tools có bộ công cụ C++ và Windows SDK. Kho mã nguồn chứa cấu hình Cargo và tài nguyên Win32 cần cho bản build. Chuẩn bị tệp kỳ thi và bộ cài riêng khi triển khai.

```powershell
git clone https://github.com/leduwn/StartSEB.git
cd StartSEB
cargo test --locked
cargo build --locked --release
```

Tệp thực thi được tạo tại `target\release\StartSEB.exe`. Bản build Cargo mặc định chưa có chữ ký số. Khi phân phối cho máy bật Smart App Control, hãy ký tệp thực thi bằng chứng thư Code Signing được Windows tin cậy và kiểm tra chữ ký trước khi đóng gói. [Hướng dẫn ký ứng dụng của Microsoft](https://learn.microsoft.com/en-us/windows/apps/develop/smart-app-control/code-signing-for-smart-app-control)

## Cấu trúc mã nguồn

| Đường dẫn | Vai trò |
| --- | --- |
| `src/pipeline.rs` | Điều phối các bước kiểm tra, khắc phục và khởi chạy. |
| `src/config/` | Tìm tệp triển khai và đọc cấu hình SEB. |
| `src/diagnostics/` | Kiểm tra màn hình, phần cứng, mạng và bộ gõ. |
| `src/seb_manager/` | Phát hiện, cài đặt và gỡ SEB. |
| `src/sanitizer/` | Xử lý tiến trình và dịch vụ xung đột. |
| `src/launcher/` | Khởi chạy SEB và theo dõi phiên. |
| `src/ui/`, `assets/` | Giao diện, manifest và tài nguyên Win32. |

## Báo lỗi

Khi mở issue, ghi phiên bản Windows, phiên bản SEB, bước gặp lỗi và thông báo xuất hiện. Nếu đính kèm báo cáo chẩn đoán, hãy che thông tin cá nhân, đường dẫn riêng và dữ liệu kỳ thi. [GitHub Issues](https://github.com/leduwn/StartSEB/issues)
