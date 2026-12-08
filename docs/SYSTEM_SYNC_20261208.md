# Đồng bộ mã nguồn hệ thống — 08/12/2026

## Nguồn đối chiếu

- GUI đang chạy trên host lab: `/home/soc/DATN/GUI`.
- Scenario runtime theo tài liệu tích hợp: `/home/soc/build_scenario_agent`.
- Contract/template: `/home/soc/DATN/final_template`.
- Định nghĩa scenario và DVWA bổ sung: `/home/soc/DA`.

Bản xuất đối chiếu 600 file nguồn/tài liệu ban đầu, sau đó bổ sung module logic
`token_budget.py`. Chỉ các file thích hợp cho gói nguồn được stage. Đây là source snapshot,
không phải bản sao VM hay bản backup đủ để khôi phục toàn bộ dữ liệu lab.

## Thành phần được cập nhật

- GUI/API, giao diện Survey và Scenario, giao diện luồng và báo cáo.
- Dashboard đánh giá SOC: Tổng quan, Phạm vi, Phân tích, Bằng chứng, Khuyến nghị.
- Mô hình điểm tổng hợp 25% Ghi nhận + 40% Phát hiện + 20% Phủ + 15% Chất lượng,
  với điều kiện chặn theo mô hình của dự án; không phải điểm chuẩn NIST/MITRE.
- Logic Survey/handoff, preflight, execution/report và xử lý phiên.
- Scenario planning, retrieval/grounding, schema, định nghĩa scenario và ability lab.
- Tests, tooling và các tài liệu handoff liên quan.
- [Bộ rule Wazuh đề xuất](../rules/wazuh/README.md): 72 rule, chưa kích hoạt trên manager.

## Bảo toàn và ngoại lệ

Bản trên host là nguồn ưu tiên khi có khác biệt. `UPGIT` local được giữ nguyên;
danh sách khác biệt và bản sao file trước khi ghi đè checkout được lưu riêng tại
workspace `backups/system_sync_20261208/`, không đưa lên GitHub.

Giữ launcher portable và `config.example.json` của repository thay vì sao chép
cấu hình triển khai riêng. Không đổi model, provider, budget hoặc key trên host.

Theo giới hạn đọc/sửa của workspace, `GUI/engine/llm*.py` và `fixed_cases.py`
không được đọc hay đồng bộ trong lần này; bản đã có trong repository được giữ nguyên.
Do đó không tuyên bố toàn bộ file triển khai giống từng byte với checkout.
Cần rà soát tương thích các module này trước khi dùng checkout để triển khai môi trường mới.

Không công khai: credential, `.env`, cấu hình thật, cookies, kết quả Survey/Scenario,
executions, telemetry reports, audit, scenario packages/library riêng, môi trường ảo,
model cache, SQLite/FAISS/index hoặc upstream raw corpus. Các dữ liệu này vẫn ở môi trường gốc.
Không xóa hàng loạt file cũ chỉ vì không nằm trong danh sách xuất của host.

## Xác minh

- 38 test SOC/evaluator chạy offline trên checkout: đạt.
- 14 file JavaScript trong `GUI/static`: `node --check` đạt.
- Các file Python mới/cập nhật đã được kiểm tra cú pháp mà không import/chạy nghiệp vụ.
- Kiểm tra nội dung chuẩn bị commit để tránh đưa credential đã biết và token/key literal lên Git.
- XML Wazuh giữ nguyên SHA-256 đã xác minh; kết quả riêng nằm trong `rules/wazuh/verification.json`.

Các kiểm tra trên không chứng minh toàn bộ ứng dụng đã qua E2E. Không gọi LLM trả phí,
không thực thi CALDERA/victim, không restart GUI/Wazuh và không chỉnh lịch sử phiên trong lần sync.

## Dùng bản nguồn này

Chuẩn bị dependency theo manifest của từng thành phần, cấp cấu hình và secret riêng,
khôi phục nguồn catalog phù hợp và chỉ dựng index qua quy trình đã được duyệt.
Các tài liệu cũ nói về Gemini, endpoint cũ hoặc trạng thái planning-only là ghi chú lịch sử;
không dùng chúng để suy ra cấu hình/model hiện tại. Bản nguồn không tự mang theo dữ liệu dashboard lab.

Đối với rule Wazuh: kiểm tra trên ruleset thử nghiệm bằng engine Wazuh trước,
rồi mới triển khai theo quyền quản trị và chạy lại cùng bộ kịch bản để so sánh trước–sau.
