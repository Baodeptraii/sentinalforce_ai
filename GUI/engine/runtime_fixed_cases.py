"""Static manifest of the five fixed demo cases.

Mirrors the runtime registry (build_scenario_agent/scenario_agent/fixed_cases.py
CASES) for GUI-side display, classification and execution policy. The runtime
catalog revision hashes for every step are pinned in engine/execution_context.py
FIXED_SOURCES; a mismatch there blocks execution instead of silently accepting.
"""
CASE_TITLES = {
    'EP-01': 'EP-01 — Rà quét thông tin máy (discovery)',
    'EP-02': 'EP-02 — Mô phỏng hành vi ransomware trên thư mục lab',
    'EP-03': 'EP-03 — Mô phỏng beaconing và truyền file giả lập tới receiver nội bộ',
    'WEB-01': 'WEB-01 — DVWA SQL Injection + Reflected XSS (mức low)',
    'WEB-02': 'WEB-02 — DVWA Brute Force giới hạn 5 lần thử',
}
CASE_SCOPE = {
    'EP-01': ['endpoint'],
    'EP-02': ['endpoint'],
    'EP-03': ['endpoint'],
    'WEB-01': ['web', 'endpoint'],
    'WEB-02': ['web', 'endpoint'],
}
CASE_CHAINS = {
    'EP-01': [
        'f8de05d1741dcc468f772ab0ff4dac72',
        'a6bff7612c9f5dec9c44574181feac26',
        'dca8b042fcdffcc1f5cddcff4122c434',
        'feaced8f-f43f-452a-9500-a5219488abb8',
        '670f7a429a198da72915103c264bded4',
        'e06fb51c7690053f4bee3efd998a621b',
    ],
    'EP-02': [
        'lab-dir-create-000000000004',
        'lab-files-hash-000000000005',
        'ransom-append-000000000006',
        'ransom-rename-note-000000000007',
        'scoped-cleanup-000000000003',
    ],
    'EP-03': [
        'http-beacon-seq1-000000000017',
        'http-beacon-seq2-000000000018',
        'http-beacon-seq3-000000000019',
        'http-beacon-seq4-000000000020',
        'http-beacon-seq5-000000000021',
        'exfil-prep-000000000022',
        'exfil-send-000000000023',
    ],
    'WEB-01': [
        'dvwa-login-page-000000000008',
        'dvwa-login-post-000000000009',
        'dvwa-security-low-000000000010',
        'sqli-baseline-000000000011',
        'sqli-union-probe-000000000012',
        'xss-reflection-000000000013',
        'xss-browser-exec-000000000014',
    ],
    'WEB-02': [
        'dvwa-login-page-000000000008',
        'dvwa-login-post-000000000009',
        'dvwa-security-low-000000000010',
        'brute-wrong-attempts-000000000015',
        'brute-final-attempt-000000000016',
    ],
}
# Canonical request texts; identical to the runtime CASES request_text values.
CASE_REQUEST_TEXT = {
    'EP-01': ('Trên Windows 192.168.1.150, dùng bộ demo đã kiểm chứng để liệt kê tiến trình, '
              'dịch vụ, thông tin hệ điều hành, tài khoản cục bộ, chia sẻ mạng và kết nối mạng; '
              'chỉ đọc, không thay đổi hệ thống.'),
    'EP-02': ('Trên thư mục demo C:\\SOC-Lab\\EP02\\demo của máy lab: tạo thư mục và file mẫu kèm '
              'baseline hash, thêm/sửa/đổi tên file và ghi ransom note với đối chiếu hash trước/sau, '
              'rồi dọn dẹp đúng phạm vi demo.'),
    'EP-03': ('Từ máy lab, mô phỏng C2: gửi đúng 5 heartbeat HTTP cách nhau 3 giây tới receiver nội bộ '
              'đã duyệt, sau đó truyền một file văn bản giả lập dưới 64 KiB; xác minh receipt và hash hai đầu.'),
    'WEB-01': ('Kiểm thử SQL Injection và reflected XSS giới hạn trên DVWA mức low: '
               'phiên hợp lệ có CSRF, probe union SQLi kiểm chứng theo dữ liệu mẫu có baseline đối chứng, '
               'và XSS marker vô hại được chứng minh thực thi trong trình duyệt thật.'),
    'WEB-02': ('Trên DVWA mức low, kiểm thử brute force giới hạn: phiên hợp lệ có CSRF trước đó, '
               'thử tối đa 5 lần đăng nhập trên module brute force với xác minh từng lần thử.'),
}

# Step dependencies (1-based step index -> list of step indices it requires).
# A step whose dependencies did not complete is skipped; independent steps
# still run when continue_on_error is enabled. Absent index = no dependency.
CASE_STEP_DEPS = {
    'EP-01': {},
    'EP-02': {2: [1], 3: [2], 4: [2]},
    'EP-03': {7: [6]},
    'WEB-01': {2: [1], 3: [2], 4: [3], 5: [4], 6: [3], 7: [3]},
    'WEB-02': {2: [1], 3: [2], 4: [3], 5: [3]},
}
