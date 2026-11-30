# chicken-invaders-4-Decompilation
> **Lưu ý về mục đích nghiên cứu & Miễn trừ trách nhiệm:**
> * **Mục đích nghiên cứu:** Tài liệu và quy trình này phục vụ mục đích **nghiên cứu kỹ thuật, phân tích cấu trúc binary (Mach-O ARM64) và tìm hiểu cách thức vận hành của game Chicken Invaders 4 trên iOS (chỉ hỗ trợ kiến trúc ARM64)**—không phải hướng dẫn hack, cheat hay gian lận trong game.
> * **Miễn trừ trách nhiệm:** Mọi thông tin chỉ mang tính tham khảo học thuật/kỹ thuật đảo ngược cơ bản trên file local của riêng bạn. Bạn tự chịu hoàn toàn trách nhiệm về việc tuân thủ pháp luật hiện hành, điều khoản sử dụng phần mềm, bản quyền trí tuệ cũng như mọi rủi ro (lỗi file, crash ứng dụng, mất dữ liệu hoặc ảnh hưởng đến thiết bị) khi phân tích hay chỉnh sửa file thực thi.
> 
> 

---

## 1. Tư duy logic & quy trình tìm điểm cần thiết

Thay vì mò mẫm ngẫu nhiên trong hàng triệu byte mã máy ARM64, quy trình đi từ **quan sát hành vi** đến **thu hẹp cấu trúc** rồi mới **chọn điểm cắt tối thiểu**:

* **Biến hành vi game thành chuỗi logic:** Liên kết các biểu hiện ngoài màn hình (trúng đạn/gà/đá/boss nổ, giảm mạng, game over) với chuỗi xử lý bên trong (`va chạm → đổi trạng thái chết → hiệu ứng → trừ mạng/end-game`). Điểm mấu chốt là phát hiện **đường chết thứ hai** (đạn địch) nằm ngoài vòng lặp va chạm vật chất thông thường, và mọi đường chết đều hội tụ về **lệnh chuyển trạng thái chết**.
* **Phễu thu hẹp 6 tầng:**
1. **Cấu trúc Mach-O 64-bit:** Khoanh vùng segment code `__TEXT` (`LC_SEGMENT_64`), quy đổi địa chỉ theo công thức `file_offset = VA − 0x100000000`.
2. **Nhãn/dấu vết có sẵn trong binary:** Tận dụng symbol/function starts, RTTI typeinfo (`PlayerObject`...), chuỗi assert/tên file nguồn (`UfoSaucerChicken.cpp`, `Egg.cpp`...) để thu hẹp phạm vi.
3. **Duy nhất hóa điểm chuyển trạng thái:** Quét các lệnh gọi đổi state kèm hằng số; nhánh chuyển sang state chết xuất hiện **duy nhất một lần** giúp định vị chính xác `PlayerObject::takeDamage` (`0x1004ACCC4`).
4. **Đọc ngữ cảnh & dựng chuỗi đầy đủ:** Phân tích `takeDamage` (kiểm tra trạng thái, `hasShield` tại `0x1004AC6C4`, `setState(4)`, hiệu ứng, gọi `GameController` tại `0x1003717A8`) và truy ngược vtable/dispatcher `GameObject::checkCrashCollisions` (`0x10037356C`).
5. **Chọn điểm cắt tối thiểu:** Ưu tiên lệnh/hàm ít tác dụng phụ nhất theo mục tiêu (chặn tại `takeDamage`, ép `hasShield` trả về `1`, chặn `checkCrashCollisions`, hoặc đổi `cbnz` thành `b` giữ nguyên đích nhảy).
6. **Xác thực byte signature:** Đối chiếu byte thực tế tại offset trước khi ghi; nếu không khớp thì **SKIP** để tránh vá nhầm chỗ khi khác bản build.


* **Nguyên tắc biến đổi ARM64 & kiểm chứng runtime:** Lệnh ARM64 dài cố định 4 byte, nhiều cặp lệnh đối ứng chỉ khác nhau vài bit (ví dụ `mov w0,#0; ret` / `mov w0,#1; ret`, `cbnz` → `b`, `sub` → `add`, `nop`). Mọi giả thuyết tĩnh đều phải kiểm chứng lại bằng chạy thực tế (runtime) và đối chiếu trong disassembler qua các địa chỉ cốt lõi.

---

## 2. Cách chạy file Python (`patch_ci4_survival_v6.py`)

Script hoạt động theo cơ chế đối chiếu từng bản ghi `{offset, expect_bytes, patch_bytes, desc}`, giải nén IPA, định vị binary và segment `__TEXT`, kiểm tra byte kỳ vọng, ghi patch, xóa chữ ký cũ (`LC_CODE_SIGNATURE`) và đóng gói lại IPA:

```bash
# Chạy nhóm SURVIVAL mặc định (E1–E5)
python3 patch_ci4_survival_v6.py --ipa ci4.ipa

# Chỉ định tên file IPA đầu ra
python3 patch_ci4_survival_v6.py --ipa ci4.ipa --out out.ipa

# Chạy thử để kiểm tra byte kỳ vọng, không ghi ra file mới
python3 patch_ci4_survival_v6.py --ipa ci4.ipa --dry-run

# Bật thêm các nhóm tùy chọn (--extras)
python3 patch_ci4_survival_v6.py --ipa ci4.ipa --extras v3,death-bonus

# Chỉ chạy nhóm extras, bỏ qua SURVIVAL mặc định
python3 patch_ci4_survival_v6.py --ipa ci4.ipa --no-survival

```
