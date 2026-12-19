# Pwntools Helper Functions: Bộ lệnh viết tắt tăng tốc viết Exploit

## 1. Giới thiệu

Khi làm các bài CTF mảng **Binary Exploitation (Pwn)** bằng thư viện **pwntools** (Python 3), chúng ta phải lặp đi lặp lại rất nhiều thao tác gửi dữ liệu như `p.sendlineafter(...)`, `p.send(str(num).encode())`, hay in log `log.info(...)`. Việc gõ đầy đủ các hàm này vừa tốn thời gian, vừa khiến script khai thác trở nên dài dòng và khó đọc.

Đoạn code dưới đây là một **template helper** sử dụng hàm `lambda` giúp rút gọn toàn bộ các thao tác giao tiếp cơ bản, đồng thời hỗ trợ linh hoạt khi cần tương tác với nhiều tiến trình cùng lúc.

```python
info = lambda msg: log.info(msg)
s = lambda data, proc=None: proc.send(data) if proc else p.send(data)
sa = lambda msg, data, proc=None: proc.sendafter(msg, data) if proc else p.sendafter(msg, data)
sl = lambda data, proc=None: proc.sendline(data) if proc else p.sendline(data)
sla = lambda msg, data, proc=None: proc.sendlineafter(msg, data) if proc else p.sendlineafter(msg, data)
sn = lambda num, proc=None: proc.send(str(num).encode()) if proc else p.send(str(num).encode())
sna = lambda msg, num, proc=None: proc.sendafter(msg, str(num).encode()) if proc else p.sendafter(msg, str(num).encode())
sln = lambda num, proc=None: proc.sendline(str(num).encode()) if proc else p.sendline(str(num).encode())
slna = lambda msg, num, proc=None: proc.sendlineafter(msg, str(num).encode()) if proc else p.sendlineafter(msg, str(num).encode())
```

---

## 2. Quy tắc đặt tên & Tham số

Để nhớ nhanh bộ lệnh này mà không cần tra cứu lại, chỉ cần ghi nhớ quy tắc ghép chữ cái:

* **`s` (send):** Gửi dữ liệu.
* **`l` (line):** Tự động nối thêm ký tự xuống dòng `\n` vào cuối dữ liệu (tương đương nhấn `Enter`).
* **`n` (number):** Dành riêng cho dữ liệu dạng số (`int`/`float`), tự động ép kiểu sang `bytes` bằng `str(num).encode()`.
* **`a` (after):** Đợi chương trình mục tiêu in ra chuỗi `msg` rồi mới thực hiện gửi dữ liệu.

**Ý nghĩa các tham số:**
* `p`: Biến toàn cục mặc định lưu tiến trình mục tiêu (`process()` hoặc `remote()`).
* `proc=None`: Tham số tùy chọn. Nếu không truyền, hàm mặc định gọi trên `p`. Nếu truyền (ví dụ `proc=p2`), hàm sẽ thực thi trên tiến trình `p2`.
* `msg`: Chuỗi mốc (dạng `bytes`) cần đợi trước khi gửi.
* `data`: Dữ liệu gửi đi (dạng `bytes`).
* `num`: Giá trị số cần gửi.

---

## 3. Bảng tra cứu chi tiết

| Lệnh | Tương đương trong Pwntools | Mô tả chức năng |
| :--- | :--- | :--- |
| **`info(msg)`** | `log.info(msg)` | In thông báo thông tin ra màn hình (`[*] ...`). |
| **`s(data, proc)`** | `p.send(data)` | Gửi `data` trực tiếp, **không** kèm `\n`. |
| **`sa(msg, data, proc)`** | `p.sendafter(msg, data)` | Đợi `msg` rồi gửi `data`, **không** kèm `\n`. |
| **`sl(data, proc)`** | `p.sendline(data)` | Gửi `data` **có** kèm `\n`. |
| **`sla(msg, data, proc)`** | `p.sendlineafter(msg, data)` | Đợi `msg` rồi gửi `data` **có** kèm `\n`. |
| **`sn(num, proc)`** | `p.send(str(num).encode())` | Chuyển số sang `bytes` rồi gửi, **không** kèm `\n`. |
| **`sna(msg, num, proc)`** | `p.sendafter(msg, str(num).encode())` | Đợi `msg` rồi gửi số dạng `bytes`, **không** kèm `\n`. |
| **`sln(num, proc)`** | `p.sendline(str(num).encode())` | Chuyển số sang `bytes` rồi gửi **có** kèm `\n`. |
| **`slna(msg, num, proc)`** | `p.sendlineafter(msg, str(num).encode())` | Đợi `msg` rồi gửi số dạng `bytes` **có** kèm `\n`. |

---

## 4. Ví dụ áp dụng trong Exploit Script

Giả sử ta có một bài Heap/Menu cơ bản với các chức năng chọn menu, nhập kích thước và nhập nội dung:

```python
from pwn import *

exe = ELF('./chall', checksec=False)
p = process(exe.path)

# --- Helper Functions ---
info = lambda msg: log.info(msg)
s = lambda data, proc=None: proc.send(data) if proc else p.send(data)
sa = lambda msg, data, proc=None: proc.sendafter(msg, data) if proc else p.sendafter(msg, data)
sl = lambda data, proc=None: proc.sendline(data) if proc else p.sendline(data)
sla = lambda msg, data, proc=None: proc.sendlineafter(msg, data) if proc else p.sendlineafter(msg, data)
sn = lambda num, proc=None: proc.send(str(num).encode()) if proc else p.send(str(num).encode())
sna = lambda msg, num, proc=None: proc.sendafter(msg, str(num).encode()) if proc else p.sendafter(msg, str(num).encode())
sln = lambda num, proc=None: proc.sendline(str(num).encode()) if proc else p.sendline(str(num).encode())
slna = lambda msg, num, proc=None: proc.sendlineafter(msg, str(num).encode()) if proc else p.sendlineafter(msg, str(num).encode())

# --- Exploit ---
def add_note(size, content):
    slna(b"> ", 1)            # Chọn chức năng 1
    slna(b"Size: ", size)     # Nhập kích thước
    sa(b"Content: ", content) # Dùng sa() để tránh gửi thừa byte '\n' nếu chương trình dùng read()

add_note(0x20, b"A" * 0x20)
info("Đã cấp phát chunk đầu tiên thành công!")

# Trường hợp cần tương tác với một kết nối/tiến trình thứ hai
# p2 = remote('127.0.0.1', 1337)
# slna(b"> ", 2, proc=p2)

p.interactive()
```

---

## 5. Lưu ý khi sử dụng

* **Phân biệt `send` (`s`, `sa`) và `sendline` (`sl`, `sla`):** Nếu chương trình mục tiêu đọc input bằng `read(0, buf, size)` với độ dài chính xác, hãy ưu tiên dùng `s`/`sa`. Dùng `sl`/`sla` sẽ gửi thừa ký tự `\n` (`0x0a`), dễ gây lệch input ở lần đọc tiếp theo hoặc làm hỏng byte đầu của địa chỉ/canary.
* **Kiểu dữ liệu `bytes` trong Python 3:** Các tham số `msg` và `data` luôn nên để dạng `bytes` (thêm tiền tố `b"..."`) để tránh cảnh báo `BytesWarning` từ pwntools.
* **Tránh bị treo (EOF/Timeout) với nhóm hàm `a` (`after`):** Đảm bảo chuỗi `msg` khớp chính xác từng ký tự (bao gồm cả dấu cách cuối dòng như `b"> "` hay `b"Input: "`) với những gì chương trình in ra. Nếu chương trình không in ra `msg`, script sẽ đợi vô hạn.
