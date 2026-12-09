# Thiết kế ô đánh giá tổng thể năng lực phát hiện SOC

## 1. Kết quả kiểm tra trực tiếp hệ thống

Đã SSH tới `192.168.1.164`, đọc dashboard `/assessment.html`, API `/api/soc-assessment` và mã `engine/soc_model.py` đang chạy. Chỉ đọc, không đổi mã hoặc cấu hình trên host trong lượt thiết kế này.

Snapshot quan sát: `dbaa5fa0ac42b9c698ecc77b9dbccf7ec282c951c3f52a8b4b0ef6b532d05766`. Dashboard đã có thay đổi so với handoff trước, cần dùng mã host hiện tại làm nền khi triển khai.

| Chỉ số trang hiện tại | Số liệu | Cách hiểu đúng |
|---|---:|---|
| Nhật ký đã lưu | 182 | Bao gồm nhiều trạng thái, không đồng nghĩa tất cả đã chạy |
| Lần chạy đưa vào tổng hợp hiện tại | 50 | Theo bộ lọc bước completed và vai trò trong model |
| Bước đang được tổng hợp | 199 | Không phải 199 hành vi độc lập đã xác minh |
| Bước có cảnh báo | 190/199 ≈ 95% | Khả năng quan sát cảnh báo trong dữ liệu được tổng hợp |
| Bước có alert gắn ATT&CK | 51/199 ≈ 26% | Có tag kỹ thuật, không tự chứng minh phát hiện đúng |
| Bước khớp kỹ thuật hoặc verdict cũ detected | 7/199 ≈ 4% | Tầng đối chiếu metadata/evaluator lịch sử |
| Chỉ có cảnh báo chung | 139/199 | Không đủ để nhận diện hành vi tấn công cụ thể |
| Không thấy cảnh báo theo tầng hiển thị | 9/199 | Cần xác minh execution/thu thập để gọi là bỏ sót |
| Kỹ thuật/giai đoạn trong bảng hiện tại | 31 / 9 | Theo mapping trình bày hiện tại |
| Tài liệu alert / rule | 2.684 / 45 | Số lượng quan sát, không phải số tấn công phát hiện |

API còn giữ bộ đánh giá nghiêm ngặt sáu ca: cả sáu `not_evaluable`, không có cặp mốc độ trễ hợp lệ, baseline không áp dụng. Hai lớp tổng hợp hiện nay có ý nghĩa khác nhau. Không lấy 95% hoặc 4% làm điểm năng lực SOC.

### Nhận xét về dashboard hiện tại

Điểm tốt: đã có tổng quan, phân giai đoạn, phân tích từng lượt, rule và dữ liệu để truy vết. Giao diện gần mục tiêu người dùng hơn bản bảng kỹ thuật trước.

Điểm cần chỉnh trước khi xếp loại:

1. `engine/soc_model.py:175` dùng verdict cũ hoặc mã ATT&CK trùng để đưa bước vào tầng `det`. `base_id()` tại dòng 171 bỏ phần sub-technique, nên hai sub-technique cùng cha có thể được coi là khớp. Đây không phải kiểm chứng ngữ nghĩa phát hiện.
2. `engine/soc_model.py:197` chỉ lấy bước completed, loại một số vai trò. Cần công khai bước lỗi/thiếu dữ liệu, tránh bộ mẫu chỉ còn các bước thuận lợi.
3. `engine/soc_model.py:112` tạo danh sách alert từ tham chiếu tracking. Cần phân biệt tham chiếu tồn tại với document/host/time/behavior đã xác minh trước khi chấm.
4. Alert đang được nhận dạng chủ yếu bằng document ID tại dòng 85–89. Khi chuẩn hóa metric, dùng khóa `(index, document_id)` và quy tắc gán alert, tránh trùng hoặc nhập nhầm giữa index.
5. Khám phá hệ thống chiếm 99/199 bước. Điểm gộp theo mọi bước dễ bị nhóm này chi phối, phải có bộ thử và trọng số chốt trước.
6. Không có baseline gán nhãn nên chưa đo được chất lượng cảnh báo sai. Không có độ trễ hợp lệ nên chưa kết luận tốc độ phát hiện.

Nhận xét này không kết luận SOC đang Kém. Nó xác định rằng **lớp chấm năng lực cần tách khỏi lớp thống kê cảnh báo**.

## 2. Tên và bố cục ô tổng thể

Tên: **ĐÁNH GIÁ TỔNG THỂ NĂNG LỰC PHÁT HIỆN SOC**.

Dòng phạm vi cố định: **Trong bộ kiểm thử và cấu hình đang chọn**. Không tuyên bố đo toàn bộ hoạt động chuyên viên, ứng cứu hoặc vận hành SOC.

Ô duy nhất gồm:

1. Nhãn lớn `KÉM`, `TRUNG BÌNH` hoặc `TỐT`, kèm điểm `/100` nếu đủ điều kiện.
2. Thanh ba vùng có nhãn và vị trí điểm; không chỉ dùng màu.
3. Một câu trả lời “vì sao được mức này”.
4. Bốn chỉ số cấu thành, mỗi chỉ số có tử số/mẫu số hoặc công thức khi mở rộng.
5. Dòng độ đầy đủ của đánh giá: số ca hợp lệ / ca dự kiến, nhóm đã kiểm thử, thời gian đo, baseline.
6. Một hành động ưu tiên và nút `Xem cách chấm` / `Xem việc cần cải thiện`.

**Trạng thái dữ liệu thứ tư:** `ĐANG HOÀN THIỆN ĐÁNH GIÁ`. Đây là trạng thái quy trình, không phải mức năng lực thứ tư. Giữ `score=null`, `grade=null`. Không gán Kém để thay dữ liệu thiếu và không tự tăng thành Trung bình để giao diện đẹp.

Đối với dữ liệu hiện tại, ô hiển thị trạng thái này, bên dưới vẫn đưa 50 lượt, 199 bước, 190 bước có alert, 7 bước khớp kỹ thuật với nhãn **số liệu quan sát**. Không hiện thanh điểm ở vị trí 0.

## 3. Các độ đo cần có

| Nhóm | Độ đo | Dùng làm gì |
|---|---|---|
| Phát hiện | Hành vi chính được phát hiện / hành vi chính đủ điều kiện | Thành phần chính của điểm |
| Kịch bản | Lượt phát hiện đầy đủ / lượt đủ điều kiện; kèm / tổng lượt thử | Trả lời yêu cầu kết quả cấp kịch bản |
| Bỏ sót | Số hành vi xác minh đã xảy ra nhưng không có alert phù hợp | Danh sách cần cải thiện, không tính unknown là missed |
| Tốc độ | Mean, median, P95, n; tỷ lệ phát hiện trong thời hạn đã chốt | Thành phần thời gian, ngưỡng theo nhóm hành vi |
| Chất lượng cảnh báo | Precision của tập alert có nhãn, FP/h trong baseline, FPR nếu có đơn vị âm hợp lệ | Kiểm tra độ tin cậy của cảnh báo |
| Phạm vi | Technique có ca hợp lệ / technique thuộc bộ thử, phân bố tactic/nhóm rủi ro | Điều kiện để điểm không chỉ phản ánh một nhóm dễ |
| Thu thập | Hành vi có log cần thiết / hành vi đủ điều kiện đánh giá thu thập | Chẩn đoán đường log, không thay thế detection |
| Bằng chứng | Ca đủ điều kiện / ca dự kiến, số unknown, lỗi thực thi | Điều kiện công bố điểm |
| Ổn định | Tỷ lệ phát hiện qua các lượt lặp cùng ca | Giải thích mức tin cậy, không chỉ “đã phát hiện một lần” |

Tách đánh giá Survey Agent, Scenario Agent, chi phí LLM và CIS endpoint thành các ô/chương khác. Chúng hỗ trợ bài toán, không cộng vào điểm phát hiện SOC vì có thể che khuất khả năng bỏ sót tấn công.

## 4. Rubric đề xuất

Đây là **rubric nội bộ đề xuất cho đồ án**, chưa phải tiêu chuẩn xếp hạng của MITRE/NIST. Chốt ngưỡng, trọng số, nhóm rủi ro và thời hạn trước bộ thử đánh giá chính thức, lưu phiên bản. Không chỉnh sau khi xem kết quả để nâng hạng.

```text
Điểm = 0,50 × D + 0,20 × S + 0,15 × T + 0,15 × P
```

Mọi thành phần nằm trong [0,100]:

- `D`: tỷ lệ phát hiện hành vi chính, lấy trung bình theo nhóm rủi ro đã chốt. Mặc định các nhóm có trọng số bằng nhau. Mỗi nhóm dùng detected/eligible. Không chỉ lấy trung bình mọi bước khi Discovery có nhiều bước hơn nhóm khác.
- `S`: tỷ lệ lượt kịch bản phát hiện đầy đủ, lấy trung bình theo cùng nhóm. Mỗi kịch bản có nhóm chính để tránh đếm hai lần. Hành vi chuẩn bị/dọn dẹp không tham gia.
- `T`: số phát hiện trong thời hạn / số phát hiện có mốc thời gian hợp lệ. Thời hạn xác định trước cho từng loại hành vi. Không dùng số giây mặc định cho mọi loại tấn công. Trường hợp có ca hợp lệ nhưng không phát hiện được ca nào, quy ước T=0 được ghi rõ trong rubric; trường hợp có phát hiện nhưng thiếu timestamp thì T=null và chưa công bố điểm.
- `P`: tỷ lệ alert mục tiêu được người rà soát xác nhận đúng / toàn bộ alert mục tiêu được rà soát trong dataset có nhãn bao gồm hoạt động tấn công và lành tính. Đơn vị là alert/cụm alert theo quy tắc khử trùng đã chốt. Không trộn TP alert với FN hành vi. Công bố tỷ lệ lấy mẫu và lượng hoạt động lành tính; precision phụ thuộc thành phần bộ dữ liệu.

S và D có liên quan vì S yêu cầu mọi hành vi trong một kịch bản đều phát hiện. Chọn hai thành phần có chủ đích để nhấn mạnh kết quả trọn kịch bản, không coi chúng là hai bằng chứng độc lập. Không cộng thêm điểm technique coverage lần nữa để tránh thưởng trùng cùng kết quả.

### Điều kiện đủ để công bố hạng

Các ngưỡng sau là đề xuất vận hành, không phải bảo đảm thống kê:

- Bộ thử có danh sách nhóm rủi ro áp dụng, kịch bản, hành vi chính và lý do lựa chọn được review trước. Không yêu cầu kiểm thử mọi tactic ATT&CK.
- Ít nhất 90% số ca theo manifest có kết luận hợp lệ, và **từng nhóm** cũng đạt 90%. Hiển thị toàn bộ ca loại khỏi mẫu số và lý do.
- Mỗi ca dự kiến chạy ba lượt có kiểm soát. Các ca trọng yếu bắt buộc đều được đánh giá đầy đủ.
- D, S, T, P có dữ liệu và quy tắc tính hợp lệ; có baseline đã gán nhãn theo kế hoạch lấy mẫu. Không tự chia lại trọng số khi P hoặc T vắng mặt.
- Mapping, nguồn quan sát hành vi, identity, time window, ngữ nghĩa rule và liên kết evidence đã kiểm tra.
- Báo rõ cỡ mẫu và phạm vi. Đạt các gate không tự tạo nhãn “độ tin cậy thống kê cao”. Muốn công bố confidence interval phải chọn phương pháp phù hợp các lượt lặp không độc lập.

### Phân hạng

| Mức | Điểm thô | Diễn giải |
|---|---|---|
| Kém | Dưới 60 | Bộ thử cho thấy năng lực phát hiện cần ưu tiên cải thiện |
| Trung bình | Từ 60 đến dưới 80 | Phát hiện được một phần đáng kể, còn điểm yếu cần xử lý |
| Tốt | Từ 80 | Đạt yêu cầu trên bộ thử, đồng thời qua các điều kiện Tốt bổ sung |

Điều kiện Tốt bổ sung: D≥80, S≥80, T≥80, P≥80; D của từng nhóm rủi ro áp dụng ≥60; không có ca trọng yếu đã xác minh bị bỏ sót. Nếu điểm ≥80 nhưng vướng điều kiện, hạng tối đa Trung bình và hiển thị lý do. Điểm thô vẫn giữ nguyên, không sửa số để khớp màu.

Phân hạng dùng số chưa làm tròn. Ví dụ 79,6 không được làm tròn thành 80 rồi xếp Tốt. UI dùng một chữ số thập phân khi cần.

## 5. Ví dụ minh họa, không phải dữ liệu live

Giả sử D=80, S=70, T=75, P=90 và mọi gate hợp lệ:

```text
Điểm = 40 + 14 + 11,25 + 13,5 = 78,75
Hiển thị: TRUNG BÌNH · 78,8/100
```

Câu kết luận: “Phát hiện hành vi tương đối tốt; tỷ lệ phát hiện trọn kịch bản và đúng thời hạn còn cần cải thiện.”

Hành động ưu tiên phải lấy từ các ca cụ thể, không mặc định “bổ sung rule” nếu chưa kiểm tra nguyên nhân.

## 6. Contract triển khai

```json
{
  "rubric_version": "soc_overall_proposal_1",
  "scope_id": "assessment_manifest_id",
  "status": "insufficient_evidence",
  "score": null,
  "grade": null,
  "components": {"D": null, "S": null, "T": null, "P": null},
  "weights": {"D": 0.50, "S": 0.20, "T": 0.15, "P": 0.15},
  "gates": [],
  "grade_cap_reasons": [],
  "sample_counts": {},
  "evidence_refs": [],
  "priority_action": null
}
```

- Tạo module scoring riêng đọc kết quả xác minh, không dùng `step_tier` của portfolio làm đáp án chuẩn.
- Giữ portfolio hiện tại để xem dữ liệu và đối chiếu metadata, đặt tên rõ là “quan sát cảnh báo”.
- Cùng snapshot cung cấp score cho GUI/Word/JSON. Thay rubric phải tạo revision và giữ lịch sử.
- Không tự chạy endpoint hoặc sửa Wazuh khi mở ô đánh giá.
- Kiểm thử: thiếu P/T, số mẫu bằng 0, một nhóm thiếu dữ liệu, ca trọng yếu bị bỏ sót, score 59.9/60/79.9/80, cap grade, trùng alert, suy giảm số ca hợp lệ, thuật toán không thay đổi theo thứ tự input.

## 7. Tài liệu tham chiếu và giới hạn

[NIST SP 800-55 Volume 1](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-55v1.pdf) hướng dẫn lựa chọn các phép đo gắn với mục tiêu và có thể đo lặp lại. [Volume 2](https://www.nist.gov/publications/measurement-guide-information-security-volume-2-developing-information-security) hướng dẫn tổ chức chương trình đo lường.

Các nguồn này hỗ trợ nguyên tắc xây dựng phép đo. Chúng **không quy định** công thức 50/20/15/15, ngưỡng 60/80, gate 90% hoặc ba lượt lặp trong tài liệu này. Đây là đề xuất cần thẩm định cho đồ án và phạm vi lab.

Đầu ra thiết kế kèm theo: `MAU_O_DANH_GIA_TONG_THE_SOC.html`. Có chế độ dữ liệu quan sát hiện tại và ví dụ minh họa để xem cách ô hiển thị. Không triển khai điểm giả lên dashboard thật.
