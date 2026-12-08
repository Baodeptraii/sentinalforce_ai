# Đánh giá SOC từ dữ liệu đã lưu

Chạy từ thư mục GUI bằng Python sẵn có của dự án:

    .venv/bin/python -B tools/evaluate_soc_suite.py --manifest tools/soc_suite_manifest.json --output /home/soc/DATN/soc_evaluations/<thư_mục_mới>

Đầu ra là evaluation.json và evaluation.md. Tệp JSON giữ hash của manifest, journal và report. Bảng Markdown cho thấy verdict trước đây và kết luận theo quy tắc của bộ đánh giá. Thư mục đầu ra phải mới và nằm ngoài kho hiện vật lịch sử. Tệp này dùng được ngoài GUI và không cần nạp lại tiến trình.

Bộ hồi cứu ghim năm ca báo cáo EP01–WEB02 và một ca Discovery theo ID và fingerprint của kế hoạch. Đây là tập minh họa theo hồ sơ đã lưu. Manifest ghi rõ các bước gộp hoặc loại khỏi mục tiêu phát hiện. Với bước lặp, một kết luận dương đủ xác nhận mục tiêu được phát hiện ít nhất một lần. Kết luận âm đòi hỏi tất cả lần lặp có đủ căn cứ. Các phân loại cấp hành vi được xét theo kỹ thuật lịch sử gắn với kế hoạch; tính đúng của ánh xạ ATT&CK vẫn cần rà soát chuyên môn.

Bộ chấm tái sử dụng verdict và tiêu chí có phiên bản của evaluator đã lưu, sau đó xác minh thêm bằng chứng hành vi độc lập, nhận dạng nguồn, cửa sổ thời gian và tham chiếu thực tế. Với kết luận âm, yêu cầu nguồn archive có thể đối chiếu và cửa sổ ingest đã đóng. Nếu một điều kiện chưa xác minh, đánh dấu chưa đủ dữ liệu và giữ ca trong mẫu số. Thời gian hoàn tất lệnh không được dùng thay mốc hành vi để tính độ trễ.

## Benchmark Agent

Các kết quả báo cáo ngày 05/12 dùng làm mốc tham chiếu: 49/51 hồ sơ Survey được bàn giao, 189/290 job hoàn tất lập kế hoạch và 181/189 plan hoàn tất có kiểm tra cấu trúc và nguồn. Phép thử sáu câu kiểm kê đạt 2/6 với truy hồi từ khóa hoặc truy hồi lai, và 6/6 khi có mã ATT&CK để tra chính xác. Các tỷ lệ này đo những đầu ra khác nhau. Đối chiếu trước/sau collector DVWA đo phần thu hồ sơ, không đo riêng giá trị của LLM.

| Phép đo đối chứng | Đơn vị ghi | Dữ liệu cần có để kết luận |
|---|---|---|
| Survey Agent và script cố định | Mỗi mục tiêu và mỗi trường trong checklist | Cùng snapshot, hai đầu ra, đáp án và nguồn kiểm chứng, số lần gọi và thời gian |
| Scenario với hoặc không dùng RAG | Mỗi yêu cầu kiểm kê và mỗi lần sinh | Cùng model và catalog, plan và rubric hành vi, ATT&CK, nguồn, lần validate |
| DeepSeek và model tham chiếu | Mỗi lần gọi và mỗi kết quả có rubric | Cùng yêu cầu, model ID theo run, trạng thái, retry, token do provider báo và bảng giá tại thời điểm đo |

Mẫu dòng benchmark: case_id, condition, run_id, model_id, correct_items, total_items, first_validation, elapsed_ms, retries, actual_input_tokens, actual_output_tokens, actual_cache_tokens, estimated_tokens, cost_usd, cost_basis, result_status.

Chưa đo đối chứng chất lượng hoặc chi phí từ các số liệu tham chiếu trên. Chỉ tính chi phí mỗi kết quả đạt khi có usage nối được với run, gồm lượt lỗi và retry. Token ước lượng và đơn giá công khai phục vụ dự toán.
