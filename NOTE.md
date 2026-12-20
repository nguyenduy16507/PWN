* <img width="558" height="281" alt="image" src="https://github.com/user-attachments/assets/4022b848-2a01-45bd-85fd-d4179db5c8e8" />
* easy:
  - Kĩ thuật khai thác nhanh bằng ID âm và kiểm soát delimiter
  - Kĩ thuật tổng quát để tìm ID đưa con trỏ đến địa chỉ mong muốn : dùng modulo(Đồng dư)
    + `python3 -c 'a=?; b=(?-?)%(1<<64); g=__import__("math").gcd(a,1<<64); print([((b//g)*pow(a//g,-1,(1<<64)//g)+k*((1<<64)//g))%(1<<64) for k in range(g)] if b%g==0 else "Vô nghiệm")'
` :   đây là lệnh tính với thanh ghi 64 bit, với 32b bit thì thay thành 32 
    + Với phép tính : `0x404100+24id≡0x404080` ta dùng lệnh: `python3 -c 'a=24; b=(0x404080-0x404100)%(1<<64); g=__import__("math").gcd(a,1<<64); print([((b//g)*pow(a//g,-1,(1<<64)//g)+k*((1<<64)//g))%(1<<64) for k in range(g)] if b%g==0 else "Vô nghiệm")' để tính ra được id `
    + Thông thường ta sẽ chỉ dùng nghiệm nhỏ nhất để phù hợp với cả biến có dấu lẫn ko dấu. Thêm `min` vào.
    + <img width="620" height="27" alt="image" src="https://github.com/user-attachments/assets/74e493ff-ef96-45ae-924d-1b89cbcd7fc7" />

* Để tính offset chuẩn khi tính địa chỉ libc base từ libc mà ta đã leak được thì cái địa chỉ đó được hiện ra với offset là dịa chỉ sau lệnh call nên ta phải lấy đúng địa chỉ phía sau lệnh call mới là offset chính xác 
 - <img width="602" height="508" alt="image" src="https://github.com/user-attachments/assets/41906030-5898-49c5-868e-5dd18d1fc218" />
 - Như ở đây offset của __libc_start_call_main để tính ra `libc_base` là 29d90
* khi gặp lỗi formatstring ta muốn leak được giá trị tại 1 địa chỉ ra thì cần tính offset tới địa chỉ đó bằng `p/d (dia_chi_can_leak - dia_chi_goc(rsp))/8 +6` : đây là giá trị hệ thập phân
* <img width="554" height="458" alt="image" src="https://github.com/user-attachments/assets/8e17ab55-4a68-44d1-823f-23e8d0af552f" />

* <img width="479" height="610" alt="image" src="https://github.com/user-attachments/assets/e1a3a230-024e-4790-b084-5d9b8ce7b9ee" />
* <img width="551" height="511" alt="image" src="https://github.com/user-attachments/assets/6739bb9c-4554-4d1e-a9d4-b716c6c5d323" />
* <img width="550" height="479" alt="image" src="https://github.com/user-attachments/assets/42b4d259-91d4-4a24-981b-6dd2b989fa8c" />

