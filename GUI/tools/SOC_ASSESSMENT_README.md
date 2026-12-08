# Báo cáo đánh giá SOC theo đợt

## Sử dụng trên GUI

Trong **Báo cáo thực thi**, chọn **Đánh giá SOC theo đợt**. Đường dẫn trong GUI là `/assessment.html`.

Trang báo cáo có năm phần: tổng quan, phạm vi phát hiện, phân tích kịch bản, bằng chứng và khuyến nghị. Nút **Tải Word** xuất đúng snapshot đã mở. Snapshot được giữ trong bộ nhớ, tối đa 16 bản. Nếu GUI khởi động lại hoặc snapshot hết thời gian lưu theo số lượng bản, tải xuống trả HTTP 409 và yêu cầu mở lại trang.

Nguồn mặc định là `tools/soc_suite_manifest.json`. Đây là bộ hồi cứu sáu phiên được ghim, không phải tự động đánh giá mọi execution trong kho. Thêm một phiên vào bộ thử cần review hành vi chính, mapping và tiêu chí trước. Không lấy số file telemetry làm số phiên kiểm thử.

## Xuất offline

Từ thư mục GUI, dùng Python hiện có của dự án:

```bash
.venv/bin/python -B tools/export_soc_assessment.py \
  --manifest tools/soc_suite_manifest.json \
  --output /home/soc/DATN/soc_evaluations/dot_moi
```

Thư mục đích phải mới, nằm ngoài các kho lịch sử được bảo vệ. Đầu ra gồm `assessment.json`, `assessment.html`, `assessment.css`, `assessment.docx`. Quy trình chỉ đọc artifact, không gọi CALDERA, endpoint, Wazuh hoặc LLM.

`--root` cho phép chỉ định bản sao artifact đã được cấp quyền đọc. Không dùng dữ liệu đã lọc để giả định toàn bộ bản gốc có cùng hash. Bản sao cần giữ bảng hash nguồn trong hồ sơ thu thập riêng.

## Đơn vị và mẫu số

- Manifest phân biệt `scenario_id` và `execution_id`. Cùng scenario có thể xuất hiện nhiều lượt, mỗi execution chỉ được khai báo một lần.
- Chỉ những lượt có journal đúng ID, plan hash và mốc bắt đầu mới vào mẫu số tổng lượt đã bắt đầu.
- Hồ sơ mất journal vẫn hiển thị riêng để đối chiếu, không được khẳng định là đã chạy hoặc chưa chạy.
- Báo cáo giữ hai tỷ lệ: phát hiện đầy đủ / lượt đủ điều kiện, và phát hiện đầy đủ / tổng lượt có dấu vết bắt đầu.
- Một ca có kết luận dương nhưng còn mục tiêu chưa xác minh vẫn thuộc nhóm cần đối chiếu.
- `aggregation` của nhóm bước mặc định là `all`. Chỉ chọn `any` khi mục tiêu đã được định nghĩa trước là “phát hiện ít nhất một lần”. Không dùng `any` để đánh giá độ ổn định qua lượt lặp.
- Mỗi technique được đếm theo ID trong manifest lịch sử. Cần review taxonomy trước khi diễn giải thành độ phủ đại diện theo tactic hoặc toàn ATT&CK.

## Bằng chứng xác minh hành vi độc lập

Bộ đánh giá không tin riêng nhãn `corroborated`. Mỗi tham chiếu phải phân giải tới file `ground_truth/<sha256>.json`, hash nội dung đúng tên file, đúng execution, đúng bước, cùng nguồn và cùng mốc thời gian.

Các trường tối thiểu trong bản ghi quan sát:

| Trường | Nội dung |
|---|---|
| execution_id | ID lượt thực thi được kiểm tra |
| step_index | Chỉ số bước theo journal |
| source_kind | endpoint_observation, receiver_receipt hoặc browser_observation |
| event_time | Mốc hành vi có timezone, nằm trong khoảng thực thi |
| observed | Kết quả xác minh thực tế từ nguồn độc lập |

Bản ghi cần đi kèm nội dung bằng chứng, cách thu nhận và thông tin người/collector xác minh phù hợp. Hash đảm bảo tính toàn vẹn, không tự chứng minh dữ liệu phản ánh thực tế. Không tạo bản ghi khẳng định hành vi chỉ để vượt điều kiện đánh giá.

`behavior_verification.steps` tham chiếu quan sát bằng `evidence_refs: [{"sha256": "<hash thực tế>"}]`, cùng `source_kind`, `event_time`, `independent` và `status`. Chỉ producer hoặc quy trình rà soát có bằng chứng mới được cấp trạng thái xác minh. Việc backfill phải tạo revision đánh giá mới, không sửa báo cáo lịch sử để thay kết luận.

Hiện bản triển khai này **kiểm tra và tiêu thụ** contract trên. Nó chưa bổ sung collector quan sát độc lập tự động cho mọi ability. Đây là một phần việc còn cần triển khai theo hành vi cụ thể, trong phạm vi lab được giao.

## Đối chiếu alert

Bộ đánh giá hồi cứu tái sử dụng tiêu chí có phiên bản từ báo cáo nguồn, rồi kiểm tra thêm:

1. Vai trò hành vi được rà soát, mapping technique khớp manifest.
2. Ground Truth độc lập có artifact hash hợp lệ.
3. Agent của event khớp identity attestation của phiên.
4. Thời gian nằm trong cửa sổ của bước.
5. Tham chiếu alert tồn tại, gán đúng bước, không mơ hồ hoặc xung đột.
6. Rule nằm trong tiêu chí đã ghim, loại các generic rule đã xác định không đủ để chứng minh hành vi mục tiêu.
7. Cùng tài liệu bị gán cho nhiều lượt/bước sẽ cần review ở mọi bên, không tùy thứ tự duyệt.
8. Kết luận âm đòi hỏi điều kiện thu thập, ingest và phạm vi nguồn được kiểm tra.

Semantic matching mới hoặc rule mới cần rà soát tiêu chí và bổ sung kiểm thử riêng. Không đổi phiên bản tiêu chí của báo cáo cũ bằng cách sửa chuỗi để làm dữ liệu “khớp”.

## Kiểm thử

```bash
.venv/bin/python -B -m unittest discover -s tests -p 'test_*soc*.py' -v
```

Fixture chỉ tạo trong thư mục tạm của unittest. Không đưa fixture vào kho dữ liệu thật. Kiểm thử không gửi traffic tới endpoint và không gọi API trả phí.

## Giới hạn phải giữ khi đọc báo cáo

- Tỷ lệ thấp hoặc số 0 thực tế được giữ nguyên. Mẫu số rỗng hiển thị “Không áp dụng”.
- Sáu phiên hồi cứu không đại diện toàn bộ năng lực SOC hay ATT&CK.
- Baseline lành tính, Precision/F1/FPR, thử nghiệm trước/sau rule và thử nghiệm lặp mới cần dữ liệu có kiểm soát riêng.
- DOCX và GUI dùng cùng projection dữ liệu. Word export dùng OOXML chuẩn, có bảng và biểu đồ PNG, không thêm dependency runtime.
