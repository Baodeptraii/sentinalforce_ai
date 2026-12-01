# Bộ triển khai Scenario Agent + RAG

Bộ mã lập kế hoạch kiểm thử SOC trong lab: Gemini chuẩn hóa yêu cầu và lập plan; LangGraph điều phối; SQLite + E5/FAISS truy hồi; Pydantic/JSON Schema và Python kiểm tra đầu ra. Chỉ lập kế hoạch, không chạy ability hoặc tạo operation CALDERA.

## Dựng môi trường mới

Trong thư mục chứa README này:

```bash
bash scripts/setup_scenario_agent.sh
```

Script tạo `.venv` độc lập (không dùng `--system-site-packages`), cài CPU PyTorch và các phiên bản trong `requirements.lock.txt`, cài package editable tại chính thư mục mới, xác minh bộ dữ liệu và chạy tests. Có Internet để tải dependency; model E5 và FAISS đã được đóng gói nên không cần tải lại. Bộ phiên bản được kiểm chứng trên Linux x86_64/Python 3.10; cần chọn lại phiên bản khi đổi nền tảng. Không sao chép `.venv` giữa các vị trí vì executable/entrypoint có thể chứa đường dẫn tuyệt đối.

Script không gọi Gemini và không tạo DOCX. Log mới do bạn chạy được đặt trong `outputs/setup/`; bộ đóng gói không mang theo log hoặc báo cáo cũ.

## Cấu hình

`.env` hiện tại được mang theo theo xác nhận đóng gói nội bộ, quyền file `600`; `.env.example` là mẫu trống. Không in key khi kiểm tra. Cấu hình hiện tại dùng `GEMINI_MODEL=gemini-3.5-flash-lite`; `GEMINI_FREE_TIER_CONFIRMED=true` là xác nhận thủ công của chủ project, không phải kiểm tra billing từ code.

```bash
.venv/bin/python -m scenario_agent doctor
.venv/bin/python scripts/verify_bundle.py --hybrid
.venv/bin/python -m unittest discover -s tests -v
```

`verify_bundle.py` kiểm tra môi trường riêng, nguồn YAML/hash, symlink, SQLite và khả năng dựng lại catalog giống từng byte, chỉ mục FAISS; `--hybrid` thử truy hồi E5 thật. Không gọi Gemini hoặc CALDERA.

## Chạy agent

```bash
.venv/bin/python -m scenario_agent run --text 'Khảo sát thông tin người dùng Windows trên endpoint để đánh giá SOC, tối đa 1 test.'
```

Lệnh này gửi yêu cầu tới Gemini API và tiêu thụ quota của project. Luồng: parse (request + hành vi nội bộ) → validate request → retrieve từng hành vi → ground_behaviors → build plan → validate plan → finalize. Đầu ra nằm trong `outputs/runs/<thoi_gian>_<muc_tieu>_<id_ngan>/`: request, kết quả retrieval, state và `scenario_plan.yml` nếu plan hợp lệ. Không đủ dữ kiện sẽ trả câu hỏi, không có ứng viên sẽ không tạo ID giả, quota trả 429 sẽ lưu điểm tiếp tục.

```bash
.venv/bin/python -m scenario_agent resume RUN_ID --clarification 'Tôi chọn phạm vi endpoint.'
.venv/bin/python -m scenario_agent resume RUN_ID
```

Lệnh đầu trả lời câu hỏi; lệnh sau tiếp tục sau quota/lỗi. Thay `RUN_ID` bằng ID thật. Nếu target/catalog/schema/model thay đổi, tạo lượt mới.

## Nguồn tri thức và tính độc lập

- `input/knowledge base/scenarios/`: 113 YAML duy nhất của các kịch bản nguồn, giữ nguyên nội dung.
- `raw/`: YAML ability/adversary CALDERA cần cho catalog; ba thư mục bổ sung chứa ability riêng, không nhân đôi chúng dưới raw.
- `quarantine/`: định nghĩa placeholder chỉ phục vụ audit, không được nạp làm ability hợp lệ.
- `ability_aliases.json`: ánh xạ có hash; `unresolved_ability_references.json`: tham chiếu còn chưa dùng được; `upstream_atomic_sources/`: chứng cứ nguồn bổ sung.
- `data/catalog_manifest.json`: nguồn tương đối với gốc bộ đóng gói, SHA-256 và revision của từng YAML. Đây là đầu vào để dựng lại SQLite mà không cần cài CALDERA.
- `data/catalog.sqlite`: catalog chuẩn hóa với đường dẫn tương đối.
- `data/rag/`: passages/mapping, embeddings, FAISS và hai manifest. Các hash đã cập nhật cho catalog và provenance trong bộ mới; văn bản, thứ tự passage và vector được giữ nguyên.
- `.cache/huggingface/`: snapshot của multilingual-e5-small và đúng các blob model/tokenizer mà snapshot tham chiếu, gồm vùng blob dùng chung cần thiết; không mang theo model khác. Các symlink chỉ trỏ bên trong bộ đóng gói.

Một số trường evidence ghi lại đường dẫn của nguồn lịch sử; chúng chỉ là thông tin xuất xứ, không được mở hoặc yêu cầu tồn tại khi dựng/chạy bộ này. Các dữ liệu thực sự đọc đều nằm trong bundle; script không tìm CALDERA, Atomic Red Team hay thư mục dự án cũ trên máy.

```bash
.venv/bin/python scripts/import_caldera_catalog.py
.venv/bin/python scripts/audit_scenario_abilities.py
.venv/bin/python -m scenario_agent check-index
```

Lệnh import dựng lại catalog chỉ từ các nguồn đã liệt kê, kiểm tra hash trước khi nhập. Để giữ khả năng tái lập, thay đổi/thêm YAML cần cập nhật manifest nguồn tương ứng. Nếu nội dung catalog hoặc passage thay đổi, phải chạy `prepare-corpus` và `build-index`. Không sửa manifest index để bỏ qua thay đổi văn bản hay vector.

```bash
.venv/bin/python -m scenario_agent prepare-corpus
.venv/bin/python -m scenario_agent build-index
```

## Phạm vi đã kiểm chứng và giới hạn

Đã kiểm chứng schema, lookup/exact retrieval, nguồn/alias, bộ lọc executor, validator plan, quota checkpoint, LangGraph với LLM fixture và E5/FAISS thật. Các bài test không gọi API. `demo_offline_nodes.py` là demo rõ nhãn fixture, lưu kết quả mới dưới `outputs/offline_fixture/`.

Đã xuất plan trong một lượt Gemini thực tế với yêu cầu khảo sát người dùng Windows; chưa có bộ benchmark đầy đủ cho chất lượng ngữ nghĩa và độ đúng của plan. Việc đóng gói không thay đổi các giới hạn này. V0.1 chưa có bộ xác minh môi trường nên validator từ chối `ready_for_review`, dữ kiện `verified` tự sinh và fact binding chưa có bằng chứng. `completed` chỉ nghĩa là xuất plan đạt các kiểm tra đã triển khai, chưa được duyệt hoặc thực thi. Executor Linux bị loại khi target Windows, Elevated bị loại nếu admin chưa sẵn sàng; phạm vi hành vi thực tế của lệnh và dependencies vẫn cần kiểm chứng trước khi duyệt.

Các ability được chọn hiện đều tính là test; setup/cleanup được mô tả trong metadata. Metadata không tự cấu hình facts hoặc operation CALDERA. Tích hợp thực thi là giai đoạn sau.

## Kiểm chứng tính độc lập của bộ bàn giao

Bộ đã chạy trong môi trường Python riêng, với các thư mục dự án cũ, CALDERA, Atomic Red Team và user-site Python bị che khỏi tiến trình. Kết quả: 14/14 tests đạt; audit đủ 113 kịch bản; dựng lại SQLite giống từng byte; dựng lại toàn bộ 2.081 vector/384 chiều từ model đóng gói và thu được vector khớp hoàn toàn. Đã thử truy hồi và xác minh tại một đường dẫn khác khi vị trí đóng gói ban đầu cũng bị che.

`BUNDLE_MANIFEST.json` ghi hash các tài sản cần bàn giao và phạm vi kiểm chứng. `.env` là cấu hình cục bộ có thể thay đổi nên không ghi hash của key vào manifest. Lượt Gemini thực tế đầu tiên đã xuất plan; chất lượng tổng thể vẫn cần đánh giá thêm, xem giới hạn ở trên. Dependency cài mới cần Internet; bộ không kèm wheelhouse hoặc `.venv`.

## Tên thư mục của từng lượt chạy

Lượt mới tự tạo thư mục dạng `20261111_153000_khao-sat-nguoi-dung-windows_af421588`. Thời gian là lúc bắt đầu theo giờ Việt Nam (UTC+7); trước parse nhãn là tên tạm. Sau phân tích hành vi có ý nghĩa đầu tiên, workflow tự tinh chỉnh theo hành vi và ứng dụng, bỏ dấu và chuẩn hóa chữ thường; cuối tên là 8 ký tự đầu UUID. Từ thời điểm đó nhãn giữ ổn định khi hỏi lại/resume. Tên folder trước khi đổi được giữ làm alias để CLI tra cứu cùng UUID. Trường hợp trùng tiền tố sẽ dùng UUID đầy đủ để bảo toàn hai lượt chạy.

`state.json` giữ nguyên UUID đầy đủ trong `run_id`, thêm `created_at` và `run_folder`. Request, retrieval, checkpoint và plan được lưu chung trong thư mục đó. `resume` chấp nhận UUID đầy đủ hoặc nguyên tên folder. Vẫn đọc được checkpoint cũ có folder UUID.

```bash
.venv/bin/python -m scenario_agent resume af421588-b6ce-4661-853c-29e3f409a44a
.venv/bin/python -m scenario_agent resume 20261111_153000_khao-sat-nguoi-dung-windows_af421588
```

Chỉ resume các lượt đang chờ thông tin/quota, lỗi có thể tiếp tục hoặc bản plan cần kiểm tra lại; lượt `completed` không tự chạy lại.

Đổi tên folder UUID cũ bằng lệnh sau, không gọi Gemini:

```bash
.venv/bin/python -m scenario_agent rename-run af421588-b6ce-4661-853c-29e3f409a44a
```

Lệnh giữ nguyên UUID và nội dung plan, cập nhật vị trí output trong state. Với lượt cũ chưa có `created_at`, thời gian được lấy từ artifact lưu sớm nhất. Không đổi tên thủ công khi một lượt đang chạy.

## Timeout và tiến độ Gemini

Mặc định `GEMINI_TIMEOUT_SECONDS=300` (cho phép 1–600 giây). Đây là timeout mỗi request, không bảo đảm dịch vụ sẽ trả lời trước hạn; HTTP 504 vẫn có thể xuất hiện do deadline phía dịch vụ. SDK gọi một attempt mỗi lượt. Lớp agent mặc định tối đa 2 lượt cho HTTP 500/502/503/504, cách nhau 5 giây; không tự đổi model. `GEMINI_MAX_ATTEMPTS` cho phép 1–3, `GEMINI_RETRY_DELAY_SECONDS` cho phép 0–60 (backoff tăng gấp đôi, tối đa 60 giây).

`GEMINI_PARSE_THINKING_LEVEL=low` áp dụng riêng bước trích xuất user request với đúng model `gemini-3.8-flash`; bước lập plan giữ mức mặc định của provider. Đặt `default` để dùng mức provider ở cả hai bước. Schema/validator và dữ liệu vẫn giữ nguyên.

Đặt `GEMINI_PROGRESS=1` để in tên node, thời gian chờ và mã lỗi lên stderr. JSON kết quả ở stdout giữ nguyên. Log không in key, header, prompt hoặc dữ liệu gửi tới Gemini. `doctor` hiển thị các tham số runtime đang có hiệu lực.

Tham khảo: https://ai.google.dev/gemini-api/docs/generate-content/api-errors và https://ai.google.dev/gemini-api/docs/generate-content/thinking

### Xử lý lỗi dịch vụ và ràng buộc plan

- Hết lượt thử lỗi tạm thời: `waiting_service`, kèm `resume_phase` và `retry_not_before` (60 giây). Hết thời gian chờ, dùng `.venv/bin/python -m scenario_agent resume <run_id>` để tiếp tục cùng checkpoint; gọi sớm không gửi API. Đây là tiếp tục theo lệnh, chưa có worker tự chạy nền.
- HTTP 429: `waiting_quota`, không tự thử lại. Lỗi kết nối/timeout: `waiting_service`, giữ checkpoint. HTTP 400 và lỗi cấu hình vẫn là lỗi cần sửa. Không tự chuyển sang model hoặc dịch vụ tính phí khác.
- Truy hồi giữ nguồn adversary dài để điều chỉnh; `reuse_eligible` cho biết có thể dùng nguyên chuỗi, `compatible_ordering` liệt kê bước tương thích. Validator vẫn kiểm tra từng bước và giới hạn tổng test.
- `adapt_adversary` bản này hỗ trợ bỏ bước và giữ thứ tự chuỗi nguồn. Thêm/thay/đảo bước dùng `compose_abilities`. Yêu cầu giữ các bước còn lại được đối chiếu theo số bước, ID hoặc tên nhận diện duy nhất; tham chiếu không rõ bị từ chối, cần diễn đạt lại. Chưa phải bộ hiểu mọi ràng buộc văn bản tự do.
- Plan phải bao phủ các technique được yêu cầu rõ trong `requested_techniques`. Technique cha có thể được bao phủ bởi technique con; chiều ngược lại không đủ. Kiểm tra nhãn catalog không chứng minh mọi mục tiêu ngôn ngữ tự nhiên đều đạt.
- Capability ghi rõ `false` loại executor tương ứng; chưa biết giữ nguyên là chưa xác minh. Plan vẫn cần duyệt và kiểm tra prerequisites trước tích hợp CALDERA. Không thực thi operation.

### Hợp đồng sinh plan theo từng run

Trước khi gọi Gemini, workflow tạo bản schema riêng trong bộ nhớ: khóa `id`, `metadata.request_id`, `metadata.target_id` bằng enum chứa đúng một giá trị ứng dụng cấp và loại trường `objective` ở gốc. Mục tiêu văn bản nằm trong `metadata.goal`. ID adversary nguồn được giữ trong provenance. Schema YAML nguồn và validator độc lập vẫn giữ nguyên; phản hồi sai không được tự sửa để qua kiểm tra. Kết quả kiểm chứng: (báo cáo cũ đã dọn; xem các báo cáo đang giữ tại `outputs/README.md`).

### Truy hồi technique và quyền/bằng chứng từ catalog

Với `requested_techniques`, SQLite tra cứu chính xác ability còn hợp lệ và tương thích target, kết hợp xếp hạng hybrid E5/FAISS. Retrieval giữ ít nhất một ứng viên cho mỗi technique có dữ liệu phù hợp và các ability ID chỉ định; giới hạn candidate có thể tăng, còn `max_tests` vẫn kiểm riêng trên plan. `retrieval.json.technique_lookup` ghi nguồn tra cứu và technique không có ứng viên phù hợp. Không thay corpus/vector.

Schema gửi Gemini loại `verified` và `ready_for_review` khi chưa có evidence registry. Các nhánh schema ghép từng nhóm ability ID với đúng privilege catalog, bắt buộc null cho quyền chưa biết. Validator độc lập giữ nguyên. Kết quả test và hai case live từng lỗi: (báo cáo cũ đã dọn; xem các báo cáo đang giữ tại `outputs/README.md`).

### Hành vi nội bộ và kiểm tra mục tiêu tiếng Việt

Người dùng không cần nêu technique, số test hoặc yêu cầu tự ghép. Bước parse đồng thời tạo phân tích nội bộ trong `behavior_analysis.json`, giữ `user_request.json` theo schema cũ. Query tiếng Anh cho từng hành vi kết hợp E5/FAISS với BM25 trên mô tả/lệnh, sau đó `ground_behaviors` độc lập đối chiếu lệnh executor và toàn bộ yêu cầu. `behavior_coverage.json` ghi nguồn chứng cứ và ứng viên bị loại. Không đủ căn cứ sẽ dừng ở `insufficient_coverage`; có thể `resume RUN_ID` để thử lại hoặc thêm `--clarification` để phân tích lại. Validator chỉ cho hoàn tất khi đủ hành vi/đúng thứ tự và không có bước ngoài chứng cứ đã đối chiếu.

Để tránh schema nguồn quá phức tạp, riêng giao tiếp model dùng tham chiếu S1/S2; ứng dụng lắp provenance từ catalog và giữ cả JSON API gốc cùng bảng tham chiếu trong state. Schema và YAML xuất cuối vẫn đầy đủ như trước. `scenario_uniqueness.json` so khớp chuỗi với các variant phân giải được, ghi rõ các variant chưa đủ tham chiếu. Model đối chiếu ngữ nghĩa không phải bằng chứng thực thi hoặc bảo đảm đúng cho mọi ngôn ngữ tự do.

Kết quả mới nhất: `outputs/verification_behavior_fix_20261113/REVIEW.md`. Các checkpoint trước pipeline v2 phải phân tích lại khi resume để có chứng cứ hành vi; plan cũ không được tự coi là đạt kiểm tra mục tiêu mới. Lệnh `retrieve --text` riêng lẻ vẫn là chẩn đoán retrieval thô, không chạy bước LLM tách/viết lại từng hành vi như workflow đầy đủ.

### Bằng chứng PowerShell nhiều dòng

Ngoài literal, đối chiếu bằng chứng hỗ trợ backtick nối dòng ở ranh giới token ngoài chuỗi/comment trên executor PowerShell. Payload/biến/chuỗi và newline thường không bị thay đổi. Evidence lưu phương thức cùng đoạn nguồn gốc; trường hợp phức tạp vẫn cần trích literal. `atomic_ordering` chỉ nhận ID đã đối chiếu và cờ reuse được kiểm theo độ phủ toàn chuỗi. Kiểm chứng: `outputs/verification_ps_continuation_20261113/REVIEW.md`.

### Làm rõ tên folder hiện có

Tên mới ưu tiên hành vi như `dvwa-command-injection`, `doc-clipboard-liet-ke-may-in`, không lấy phần mở đầu chung “đánh giá SOC”. Dùng phân tích đã lưu, không gọi thêm model. Có thể cập nhật chủ động một run đã dừng bằng:

```bash
.venv/bin/python -m scenario_agent rename-run RUN_ID --refresh-goal
```

Lệnh giữ UUID/thời gian/nội dung plan, cập nhật đường dẫn output và alias tên cũ. Báo cáo áp dụng: `outputs/verification_goal_names_20261113/REVIEW.md`.
