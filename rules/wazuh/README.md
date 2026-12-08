# Bộ rule phát hiện hành vi cho SOC lab

## Trạng thái

Bộ đề xuất ngày 07/12/2026, đóng gói ngày 08/12/2026 cho Wazuh 4.12.0.
File `115000-datn_behavior_rules.xml` có 72 rule, ID 115000–115071,
tham chiếu 31 kỹ thuật ATT&CK. Đây là phạm vi thiết kế, không phải chứng nhận
phát hiện thành công cả 31 kỹ thuật hoặc toàn bộ bước kiểm thử.

Bản này được chuyển vào thư mục deployment của GUI để lưu và chuyển giao.
Nó **chưa được cài vào Wazuh manager**, chưa restart dịch vụ và chưa chạy lại endpoint.

## Cơ sở xây dựng

- Đọc inventory trực tiếp của Wazuh: 5.949 rule; dải ID mới không trùng tại thời điểm kiểm tra.
- Đối chiếu 50 phiên, 199 bước thuộc tập dashboard và 2.684 sự kiện gốc trên Indexer.
- Nguồn sự kiện chính: Security 4688, Sysmon 1, PowerShell 4104; có một số sự kiện Registry và web.
- 1.841 sự kiện Security 4688 trong tập này không có trường dòng lệnh; bộ rule có nhánh nhận diện tên executable và nhánh dùng Sysmon/script riêng.
- Đã đọc rule Windows lab và `100700-datn_5case_rules_reviewed.xml` hiện có.

Nhóm rule: Discovery, lệnh/script Windows, Persistence/Registry, Startup shortcut,
PowerShell profile, thao tác tệp trong phạm vi lab, kết nối/truyền dữ liệu đến máy nhận lab,
SQLi/XSS request và chuỗi yêu cầu xác thực DVWA.

## Kiểm tra đã thực hiện

| Kiểm tra | Kết quả | Giới hạn |
|---|---|---|
| XML và ID | Hợp lệ; không trùng inventory đã đọc | Kiểm tra ID lại trước khi cài |
| Biên dịch PCRE2 gốc | 140 biểu thức đạt | Không thay thế Wazuh rule loader |
| Mẫu điều kiện dương/âm | 64 phép kiểm tra đạt | Chỉ bao phủ một phần điều kiện, không phải 64 phiên lab |
| Đối chiếu điều kiện với dữ liệu lịch sử | 159/2.684 sự kiện khớp ít nhất một rule | Không mô phỏng ưu tiên rule, decoder hoặc trạng thái correlation của Wazuh |

Hash XML và số liệu kiểm tra nằm trong `verification.json`. Số 159 không phải số hành vi
đã phát hiện, không phải true positive và không dùng để tính điểm SOC mới.
Không đưa raw log, tài khoản, password, API key, cookie hoặc lịch sử phiên vào gói Git này.

## Điều kiện sử dụng và kiểm thử trước khi kích hoạt

1. Kiểm tra phiên bản Wazuh, dải ID và các rule đang bật. Sao lưu cấu hình/rule trước khi thay đổi.
2. Ưu tiên manager thử nghiệm có cùng ruleset. Kiểm tra cả với bộ rule lab hiện hữu:
   `100700-datn_5case_rules_reviewed.xml` và `windows_artlab_rules.xml`.
3. Trong môi trường thử nghiệm đã được cho phép, đặt XML vào `/var/ossec/etc/rules/`.
   Kiểm tra cấu hình bằng `/var/ossec/bin/wazuh-analysisd -t`, rồi dùng
   `/var/ossec/bin/wazuh-logtest` với mẫu sự kiện đã loại dữ liệu nhạy cảm.
4. Kiểm tra ID **thực sự thắng** trong đầu ra logtest. Nhiều điều kiện khớp một sự kiện
   không có nghĩa Wazuh phát ra từng cảnh báo riêng. Rule stock/lab có thể chiếm ưu tiên;
   cần điều chỉnh quan hệ cha/con sau khi quan sát logtest, không sửa tag để ép khớp.
5. Với rule tương quan, thử chuỗi sự kiện cùng nguồn, khác nguồn, trong và ngoài cửa sổ thời gian.
   Với rule đơn, thử cả hành vi mục tiêu và thao tác quản trị bình thường.
6. Chỉ kích hoạt trên manager sử dụng thật sau khi các kiểm tra phù hợp đạt và có quyền triển khai.
   Việc kích hoạt/restart không nằm trong gói chuyển giao này.

Rollback: chỉ khôi phục hoặc bỏ file mới đã thêm, kiểm tra lại cấu hình rồi áp dụng
theo quy trình quản trị của manager. Không xóa hoặc tắt rule cũ để làm đẹp điểm số.

## Nguồn log và giới hạn cần giữ nguyên

- Sysmon Event 1/11/13, PowerShell 4104, Apache access log và FIM phải được thu thập,
  giải mã đúng trường thì nhánh tương ứng mới hoạt động. XML không tự bật thu thập log.
- Một số rule được giới hạn ở thư mục lab và máy nhận `192.168.1.164:18765`.
  Đây là scope cụ thể, phải rà soát trước khi dùng ở môi trường khác.
- Discovery là hành vi quản trị hợp lệ trong nhiều trường hợp. Cảnh báo cần được phân loại
  theo ngữ cảnh; không mặc định mọi lần chạy công cụ là tấn công.
- Script Block chứng minh nội dung script được ghi nhận; không bảo đảm mọi nhánh đã chạy.
- SQLi/XSS request là dấu hiệu thử tấn công, không chứng minh SQL trả dữ liệu hoặc JavaScript
  đã chạy trong trình duyệt. Chuỗi yêu cầu xác thực cũng không tự chứng minh đăng nhập thất bại.
- Truy vấn phần mềm qua WMI không tự chứng minh thực thi mã qua WMI.
- Không tính bước chuẩn bị dữ liệu, baseline hoặc cleanup thành mục tiêu phát hiện.

## So sánh trước và sau

Giữ nguyên bộ kịch bản, tiêu chí, phạm vi và công thức chấm. Ghi phiên bản rule cho từng lượt.
Chạy lại bằng sự cho phép riêng của người quản trị lab; kiểm tra cả hành vi mục tiêu và hoạt động
bình thường. Đối chiếu nguồn log, máy, thời điểm, nội dung cảnh báo và bằng chứng thực thi.
Chỉ sau đó mới tính lại điểm; giữ riêng lỗi thực thi và kết quả chưa xác minh.

## Tham chiếu

- [Wazuh: Custom rules](https://documentation.wazuh.com/current/user-manual/ruleset/rules/custom.html)
- [Wazuh: Rules syntax](https://documentation.wazuh.com/current/user-manual/ruleset/ruleset-xml-syntax/rules.html)
- [Wazuh: Testing decoders and rules](https://documentation.wazuh.com/current/user-manual/ruleset/testing.html)
