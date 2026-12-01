> Bản cập nhật Survey ngày 12/11/2026: xem [SURVEY_UPGRADE.md](SURVEY_UPGRADE.md) và [VERIFICATION_20261112.md](VERIFICATION_20261112.md). Các giới hạn sandbox nêu trong tài liệu lịch sử không phải trạng thái kết nối Ubuntu hiện tại.

# SOC Console — ứng dụng chính

**Thư mục chính: `/home/bao/DATN/GUI` (`~/DATN/GUI`).** Bản `~/GUI` là nguồn lưu tạm, không dùng làm điểm khởi động chính. Cổng 8765 không chứng minh bản nào đang chạy; mở **Cấu hình kết nối** để kiểm tra đường dẫn ứng dụng, chế độ và model.

## Khởi động

Một lệnh từ bất kỳ thư mục nào:

```bash
~/DATN/GUI/start.sh
```

Mở **http://127.0.0.1:8765**. Launcher chọn `GUI/.venv/bin/python`, chuyển về thư mục GUI và cố định `SURVEY_CONFIG_FILE` vào `GUI/config.json`. Có thể truyền `--port 8767` khi kiểm tra một cổng riêng. Chạy launcher không tự tạo operation; chỉ thao tác bắt đầu khảo sát mới gửi công việc.

Môi trường GUI hiện có Python 3.11.17, LangGraph 1.2.20, Pydantic 2.14.3. Dependency nằm trong `pyproject.toml` và `uv.lock`; môi trường CALDERA không được sửa. Nếu cần tái tạo virtualenv, dùng Python 3.11 riêng và cài dependency theo lock bằng uv; không dùng pip của CALDERA.

## Cấu hình

Sửa từng trường trong `config.json`, không thay toàn bộ file:

- `caldera_url`, `key_file`, `allowed_networks`: kết nối/phạm vi CALDERA. `key_file` ở gốc là key **CALDERA**.
- `orchestration_mode`: `ai` hoặc `scripts`. Bản hợp nhất giữ `ai` theo cấu hình đang dùng.
- `llm.base_url`, `llm.model`, `llm.key_file`: cấu hình **LLM riêng**. Model giữ `gemini-3.5-flash-lite`, không đổi model khi lỗi.
- `llm.max_steps`, `max_seconds`, `timeout_seconds`, `max_output_tokens`: giới hạn vòng AI. Không có retry HTTP 400 hoặc tự fallback sang scripts.
- `web_ports`, `web_paths`, `dvwa_paths` và các giới hạn probe giữ cấu hình đã có.

Các biến môi trường đang được hỗ trợ vẫn có tác dụng: `CALDERA_URL`, `CALDERA_KEY_FILE`, `CALDERA_KEY`, `SURVEY_LLM_BASE_URL`, `SURVEY_LLM_MODEL`, `SURVEY_LLM_API_KEY`. Chỉ gửi mode/model và thông tin nhận diện ứng dụng xuống frontend, không gửi key. Không in key vào log.

## Khảo sát và kết quả

Nhập IP, chọn endpoint/web/cả hai và tùy chọn DVWA. Preflight xác minh phạm vi, agent duy nhất còn mới, executor và trạng thái operation. Quyền User chỉ cảnh báo; từng tool vẫn bị giới hạn tham số/phạm vi. Không cài ART hoặc dùng ART làm prerequisite chung.

AI dùng LangGraph để chọn tool trong allowlist: `collect_endpoint`, `probe_web`, `probe_dvwa`, `finish_survey` theo scope. Tool evidence qua Pydantic; profile do code tạo từ bằng chứng. Pydantic không kiểm chứng sự thật của môi trường. Nội dung banner/log là dữ liệu không tin cậy, không là chỉ thị hệ thống.

Các trạng thái hiển thị riêng: đang chạy, hoàn tất, hoàn tất còn thông tin chưa xác minh, một phần, thất bại/bị gián đoạn. `report.json=partial` luôn giữ nhãn một phần kể cả đã có profile. Mỗi lượt có timeline các sự kiện thật được code ghi lại, không có phần trăm tiến độ hoặc lý do LLM tự suy đoán.

Tóm tắt capability/telemetry được tách khỏi JSON/log kỹ thuật có thể mở rộng. Null là **Chưa xác minh**, false là **Không**; trường web/DVWA bị loại khỏi request được ghi **Ngoài phạm vi khảo sát** khi chưa có giá trị quan sát. Wazuh/Sysmon service chạy không chứng minh ingestion.

`outputs/<run-id>/` giữ request, profile, report, evidence, trace và trạng thái. Lỗi sau khi đã thu thập vẫn giữ bằng chứng và xuất profile một phần khi có thể. Các run từ cả hai bản đã giữ, run trùng được so sánh nội dung; không ghi đè im lặng. Refresh chỉ đọc/poll job đang có, không tự tạo operation mới.

### Tải profile

File nội bộ vẫn là `target_profile.json`. Tên tải do `Content-Disposition` tạo từ IP chuẩn hóa, thời điểm UTC đã ghi trong run và **toàn bộ run ID** để tránh cả trường hợp trùng 8 ký tự đầu:

```text
target_profile_192-168-73-130_20261111T085714Z_1258e4a1534541a49a17557578bf6c13.json
```

Tải lại cùng run cho cùng tên, không tạo bản sao mới trên server và trả nguyên byte của JSON đã lưu. Với profile lịch sử legacy, GUI chuẩn hóa trong bộ nhớ khi chuyển sang Scenario; file tải vẫn giữ nội dung bằng chứng gốc. Trình duyệt có thể thêm `(1)` khi tải lại; server không kiểm soát ghi đè trong Downloads.

## Scenario, dataset và màn hình luồng

Giữ các màn hình `#scenario`, `#library`, `#flow`, cùng lịch sử và nút chuyển profile từ khảo sát. Scenario nhận profile chuyển tiếp/tải JSON/chọn sẵn, yêu cầu văn bản và dataset. Kho có 113 adversary, tìm kiếm/lọc/phân trang, xem và tải YAML. Phần sinh kịch bản vẫn là xem **mẫu có sẵn**, chưa có backend AI sinh kịch bản.

`#flow` là mô phỏng riêng: node/đường truyền/inspector/log, chạy/pause/step/reset và ba tình huống. Không phải sự kiện backend realtime, không cấp quyền lab qua nút phê duyệt mô phỏng.

Chuẩn chung ở `../final_template/`; ba nhóm input nghiệp vụ là `user_request`, `target_profile`, `dataset`. Không thêm đầu vào danh mục riêng. Bộ ability đầy đủ và chuẩn hóa liên kết target ID vẫn chờ công việc sau.

## Kiểm tra

Từ `~/DATN/GUI`:

```bash
.venv/bin/python tools/verify_offline.py
```

Kiểm tra API LLM **hai lượt**, chỉ tool giả lập, không CALDERA/victim, tối đa 2 request mỗi lần chạy; không retry:

```bash
.venv/bin/python -B -m engine.check_llm
```

Kiểm tra này yêu cầu model gọi tool, gửi lại assistant message có metadata và tool result với đúng call ID, rồi yêu cầu model xác nhận nonce trả về. Nó không đánh giá chất lượng khảo sát hoặc detection SOC.

Trong sandbox của phiên hợp nhất, API thật bị lỗi DNS; chưa xác minh nhiều lượt với Gemini thật. Socket localhost cũng bị chặn nên chưa restart GUI hoặc kiểm tra bố cục laptop bằng trình duyệt thực. Chi tiết, backup và rollback: **`MERGE_AND_AI_FIX.md`**. Không coi test một lượt cũ hoặc mock mới là bằng chứng API thật đã sửa xong.

## Chuẩn hóa khảo sát web

Xem [WEB_PROFILE.md](WEB_PROFILE.md) về dịch vụ theo origin, ứng dụng theo base URL, bằng chứng request riêng, null/readiness và chẩn đoán HTTPS. Giao diện nhóm dịch vụ/ứng dụng và cho mở các URL/lỗi kỹ thuật; DVWA login 200 không xác minh đăng nhập. Profile cũ được đọc tương thích trong Survey/Scenario; JSON lịch sử tải xuống không bị viết lại.

Ví dụ offline từ lượt `f273cfc2e7604db999778e4de0873723` ở [review/web-f273cfc2e7604db999778e4de0873723/target_profile.json](review/web-f273cfc2e7604db999778e4de0873723/target_profile.json), kèm report, bằng chứng và comparison. HTTPS của lượt cũ chỉ ghi URLError, không đủ xác định nguyên nhân; task này không sửa Windows.

## Xác minh đăng nhập DVWA

Survey đã hỗ trợ đăng nhập bằng credential cấu hình riêng, xác minh index và đọc security level. Xem [DVWA_SESSION.md](DVWA_SESSION.md) và chạy `.venv/bin/python -B -m engine.check_dvwa` từ thư mục GUI để kiểm tra riêng, không chạy CALDERA.

## Phạm vi HTTP của lab

Mục tiêu `192.168.73.130` được giới hạn HTTP:80 bằng `web_scope_by_target`, áp dụng cả probe và xác thực DVWA. HTTPS ngoài scope không là lỗi. Xem [HTTP_SCOPE_FIX.md](HTTP_SCOPE_FIX.md) về cấu hình mục tiêu khác, tham chiếu bằng chứng, limitations, cảnh báo telemetry và replay offline của lượt `f32a…`.
