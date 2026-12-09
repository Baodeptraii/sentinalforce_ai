# Thiết kế bổ sung hệ thống đánh giá năng lực phát hiện SOC

## Nguồn chuẩn và mục tiêu

Đọc bản `C:\Users\NITRO 5\Downloads\De_xuat_thiet_ke_he_thong_danh_gia_nang_luc_phat_hien_SOC.docx` ngày 07/12/2026. Bản hiện tại có tiêu đề và tám hình chứa yêu cầu. SHA-256: `67fcba679904259dbadd3e0150fbd311c55361eb856ca2994580c05cdbf1d4f5`.

Sản phẩm cuối là báo cáo đánh giá năng lực phát hiện. Người dùng xem được những gì đã kiểm thử, những gì được phát hiện, những gì bị bỏ sót, tốc độ phát hiện, độ tin cậy và hướng cải thiện. Sinh và thực thi kịch bản cung cấp dữ liệu đầu vào cho phép đánh giá.

## 1. Luồng sử dụng

```mermaid
flowchart LR
    A[Chọn phạm vi và bộ thử] --> B[Kiểm tra điều kiện]
    B --> C[Xác nhận thực hiện]
    C --> D[Theo dõi từng lần thử]
    D --> E[Đối chiếu hành vi và cảnh báo]
    E --> F[Dashboard đánh giá]
    F --> G[Xem bằng chứng]
    F --> H[Ưu tiên cải thiện]
    H --> I[Kiểm thử lại cùng tiêu chí]
```

Dashboard chỉ đọc kết quả đã lưu. Nút xem báo cáo, mở bằng chứng hoặc làm mới dữ liệu không khởi chạy tấn công, thu lại telemetry hoặc thay cấu hình SOC.

## 2. Năm màn hình chính

| Màn hình | Người dùng cần biết | Thành phần | Khi mở chi tiết |
|---|---|---|---|
| Tổng quan | SOC phát hiện đến đâu? | Thẻ số lượt thử, phát hiện đầy đủ, hành vi bỏ sót, độ trễ, cảnh báo sai, phát hiện một phần; biểu đồ bốn trạng thái; kết luận ngắn | Tử số, mẫu số và các phiên cấu thành |
| Phạm vi phát hiện | Những loại tấn công nào được phát hiện? | Nhóm hành vi theo tên dễ hiểu, ô kỹ thuật ATT&CK, trạng thái và số ca hợp lệ | Kỹ thuật → hành vi → lần chạy → bằng chứng |
| Phân tích tấn công | Lần thử nào có kết quả gì? | Danh sách kịch bản, thời điểm, trạng thái thực thi, số bước, alert đã lưu và kết luận SOC | Từng bước và giải thích. Có vùng riêng cho các hành vi đã xác nhận bị bỏ sót |
| Bằng chứng | Vì sao có kết luận này? | Hồ sơ ca kiểm thử, mốc hành vi, mốc alert, độ trễ, rule và tham chiếu dữ liệu | Dữ liệu gốc đã lọc bí mật, nguồn, điều kiện khớp và phiên bản tiêu chí |
| Khuyến nghị | Cần sửa gì trước? | Vấn đề, phạm vi ảnh hưởng, hướng kiểm tra, kết quả mong đợi khi thử lại | Phân biệt nguyên nhân đã xác minh với giả thuyết cần điều tra |

Triển khai đầu dùng một dashboard có điều hướng tới năm vùng chức năng. Mỗi vùng có thể phát triển thành màn hình riêng mà giữ nguyên contract dữ liệu. Lịch sử tất cả lượt chạy là vùng phụ trợ, tách rõ khỏi bộ phiên dùng tính tỷ lệ.

## 3. Quy tắc trình bày

- Phần đầu trang dùng tên nghiệp vụ và câu kết luận. Không bắt người dùng đọc mã phiên, hash hoặc enum để hiểu kết quả.
- Luôn có trạng thái “Cần xác minh” với lý do cụ thể, không dùng khoảng trống hoặc số 0 thay dữ liệu chưa đo.
- Phân biệt số bước thực thi hoàn tất, số alert trong report và số hành vi được SOC phát hiện. Ba số này đo ba điều khác nhau.
- Số liệu thật bằng 0 vẫn được giữ. Chỉ số có mẫu số bằng 0 hiện “Chờ xác minh” hoặc “Chờ đo”, kèm số ca đang xử lý.
- Màu xanh: đã xác nhận phát hiện. Vàng: phát hiện một phần. Đỏ: đã xác nhận không có alert phù hợp. Xám: cần đối chiếu hoặc nằm ngoài bộ thử.
- Kỹ thuật ngoài bộ thử không bị tô đỏ. Tên nhóm tấn công chỉ lấy từ mapping đã review, không suy luận từ tên file hoặc tag alert.
- Không chấm “Good 82.5%” hay lấy số minh họa trong thiết kế làm số đo. Điểm tổng thể chỉ được thêm khi có rubric và trọng số được công bố trước.
- Máy tính và điện thoại dùng cùng số liệu. Chi tiết mở bằng thao tác bấm, không phụ thuộc hover.

## 4. Kiến trúc dữ liệu

```mermaid
flowchart TD
    M[Manifest: bộ thử và hành vi chính] --> E[Evaluator xác định]
    J[Journal thực thi] --> V[Xác minh hành vi độc lập]
    O[Quan sát endpoint hoặc browser hoặc receiver] --> V
    V --> E
    W[Raw events và alerts Wazuh đã lưu] --> C[Đối chiếu host thời gian ngữ cảnh]
    R[Mapping và tiêu chí có phiên bản] --> C
    C --> E
    E --> S[Snapshot kết quả bất biến]
    S --> D[Dashboard]
    S --> X[Word và JSON]
    S --> N[Khuyến nghị có bằng chứng]
```

Các lớp tách biệt:

1. **Thu thập:** lưu journal, dữ liệu nguồn, trạng thái truy vấn và cửa sổ ingest.
2. **Xác minh:** chứng minh hành vi thực tế độc lập với alert SOC.
3. **Đối chiếu:** xác định alert có đúng hành vi, máy và thời điểm hay không.
4. **Đánh giá:** tổng hợp trạng thái hành vi lên kịch bản, tính chỉ số theo manifest.
5. **Trình bày:** dashboard và báo cáo dùng cùng snapshot. Không tính lại bằng công thức khác trong trình duyệt.

## 5. Hồ sơ của một lần kiểm thử

| Nhóm | Trường cần có |
|---|---|
| Nhận dạng | Mã đợt, scenario ID, execution ID, step/behavior ID |
| Mục tiêu | Tên dễ hiểu, host/agent đã ghim, phạm vi Windows/web |
| Hành vi | Vai trò bước, kỹ thuật/tactic đã review, phiên bản nguồn ability |
| Thực thi | Bắt đầu, kết thúc, trạng thái, exit code, hash artifact |
| Xác minh | Nguồn quan sát độc lập, thời điểm hành vi, tham chiếu artifact, kết quả |
| Quan sát SOC | Nguồn log, event ID, alert document ID, rule, host, thời gian |
| Đối chiếu | Điều kiện khớp/không khớp, ambiguity, phiên bản matcher |
| Kết luận | Phát hiện, telemetry only, no telemetry, lỗi kiểm thử hoặc cần đối chiếu |
| Cải thiện | Vấn đề đã quan sát, giả thuyết nguyên nhân, hành động và tiêu chí thử lại |

Hồ sơ lịch sử không được bổ sung bằng dữ kiện bịa. Nếu rà soát lại, tạo revision kết quả mới và giữ tham chiếu bản cũ.

## 6. Quy tắc tính số liệu

- Tỷ lệ phát hiện đầy đủ = lượt phát hiện mọi hành vi chính / lượt đủ điều kiện kết luận. Hiển thị thêm tổng lượt đã thử và lượt cần đối chiếu.
- Phát hiện một phần yêu cầu có cả hành vi được phát hiện và hành vi đủ điều kiện kết luận nhưng không có alert phù hợp. Ca còn unknown không tự chuyển thành một phần.
- Hành vi bỏ sót cần có xác minh đã xảy ra, phạm vi thu thập/truy vấn hợp lệ và hết thời gian chờ. No telemetry không tự chứng minh bỏ sót.
- Độ trễ = alert phù hợp đầu tiên trừ thời điểm hành vi đã xác minh. Hiển thị số mẫu, trung bình, trung vị, P95 khi có dữ liệu.
- Cảnh báo sai cần baseline lành tính đã gán nhãn. Không coi alert ngoài cửa sổ tấn công là cảnh báo sai.
- Độ phủ là độ phủ thực nghiệm trong bộ thử. Có ca phát hiện một lần không chứng minh phát hiện mọi biến thể.
- Lịch sử có thể chứa bản preview, lần lỗi hoặc bị chặn. Chỉ lượt có dấu vết thực thi hợp lệ mới được tính đã chạy.

## 7. Ánh xạ tám hình thiết kế sang sản phẩm

| Hình | Yêu cầu | Điểm thể hiện |
|---|---|---|
| 1 | Sáu câu hỏi của người sử dụng | Thẻ kết quả, phạm vi, bỏ sót, thời gian, độ tin cậy, khuyến nghị |
| 2 | Tổng quan cấp quản lý | Thẻ chỉ số và kết luận bằng ngôn ngữ thông thường |
| 3 | Phát hiện theo giai đoạn | Ô technique hiện có; biểu đồ tactic chỉ có khi mapping đã review |
| 4 | Phân tích bỏ sót | Vùng riêng, mỗi ca nêu hành vi, kết quả và hướng kiểm tra |
| 5 | Chuyển kết quả thành hành động | Danh sách ưu tiên theo ảnh hưởng và bằng chứng |
| 6 | Hồ sơ từng ca | Thẻ mở rộng có mốc hành vi, alert, độ trễ, rule và bằng chứng |
| 7 | Bản chất đề tài là đo năng lực SOC | Kết quả đánh giá làm trung tâm, thực thi là nguồn đầu vào |
| 8 | Năm màn hình chính | Điều hướng cố định theo năm vùng chức năng |

## 8. Nghiệm thu và giới hạn dữ liệu

- Người mới mở dashboard đọc được bộ thử đang xem, đã chạy bao nhiêu, có kết luận nào và việc cần xử lý.
- Bấm từ kịch bản tới hành vi và bằng chứng đúng execution, không trộn các lượt.
- Số alert không được đưa vào tử số phát hiện nếu chưa đối chiếu.
- Dữ liệu ngoài manifest hiện ở lịch sử nhưng không thay đổi mẫu số bộ đánh giá.
- HTML và Word tải từ cùng snapshot, giữ trạng thái lịch sử.
- Responsive trên màn hình rộng và điện thoại, bảng dài cuộn được, trạng thái có chữ chứ không chỉ màu.

Các phần cần phát triển bằng dữ liệu thực nghiệm riêng: bộ mapping tactic được rà soát, collector quan sát hành vi độc lập, baseline lành tính, kiểm thử lặp và trước/sau cải thiện rule. Thiết kế có chỗ thể hiện các chỉ số này, nhưng không tự tạo số để lấp các ô.
