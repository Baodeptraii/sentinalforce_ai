"""Fixed demo-case registry and deterministic planner. No LLM in any node.

The five demo cases (EP-01, EP-02, EP-03, WEB-01, WEB-02) are hand-written and
pinned by catalog revision hash plus GUI adapter pins. When a request maps to
one of them, this module constructs the same artifact chain the LLM workflow
produces (user request, behavior analysis, retrieval, grounding coverage,
plan) deterministically, then runs the unchanged validators (validate_request,
validate_grounding, validate_plan, validate_evidence_plan) so the output is a
first-class ScenarioPlan. Nothing here rewrites executor commands: the chain,
order and content come only from the catalog records referenced below.
"""
import copy
import json
from pathlib import Path

from .config import write_json
from .catalog import connect, ability as catalog_ability
from .behaviors import validate_analysis, validate_grounding
from .target_evidence import assess_candidates, catalog_handles, filter_retrieval
from .workflow import Workflow, runtime_envelope

# Ground-quote markers select the exact command line cited as grounding
# evidence; each marker must match exactly one line of the pinned command.
GROUND_MARKERS = {
    # EP-01 stock sources (executor-cmd anchored)
    'f8de05d1741dcc468f772ab0ff4dac72': 'tasklist',
    'a6bff7612c9f5dec9c44574181feac26': 'Get-Service',
    'dca8b042fcdffcc1f5cddcff4122c434': 'systeminfo',
    'feaced8f-f43f-452a-9500-a5219488abb8': 'Win32_UserAccount',
    '670f7a429a198da72915103c264bded4': 'net share',
    'e06fb51c7690053f4bee3efd998a621b': 'netstat -ano',
    'bd527b63-9f9e-46e0-9816-b8434d2b8989': 'whoami',
    '5a39d7ed-45c9-4a79-b581-e5fb99e24f65': 'Get-Process',
    '7d8ee68f0e9731db82964f558f614608': 'ipconfig /all',
    # EP-02 split sources
    'lab-dir-create-000000000004': 'EP02_DIR_OK',
    'lab-files-hash-000000000005': 'EP02_SETUP_OK',
    'ransom-append-000000000006': 'EP02_APPEND_OK',
    'ransom-rename-note-000000000007': 'EP02_MUTATE_OK',
    'scoped-cleanup-000000000003': 'Remove-Item -LiteralPath $ns -Recurse -Force',
    # WEB session split sources
    'dvwa-login-page-000000000008': 'DVWA_LOGINPAGE_OK',
    'dvwa-login-post-000000000009': 'DVWA_SESSION_OK login_verified',
    'dvwa-security-low-000000000010': 'DVWA_SECURITY_OK security=low',
    # WEB-01 split sources
    'sqli-baseline-000000000011': 'WEB01_SQLI_BASELINE',
    'sqli-union-probe-000000000012': 'WEB01_SQLI_OK',
    'xss-reflection-000000000013': 'http_reflection_recorded',
    'xss-browser-exec-000000000014': 'WEB01_XSS_OK marker_executed_in_browser',
    # WEB-02 split sources
    'brute-wrong-attempts-000000000015': 'WEB02_BRUTE_WRONG',
    'brute-final-attempt-000000000016': 'WEB02_BRUTE_OK attempts=5 hard_bound=5',
    # EP-03 split sources
    'http-beacon-seq1-000000000017': 'EP03_BEACON seq=1 status=',
    'http-beacon-seq2-000000000018': 'EP03_BEACON seq=2 status=',
    'http-beacon-seq3-000000000019': 'EP03_BEACON seq=3 status=',
    'http-beacon-seq4-000000000020': 'EP03_BEACON seq=4 status=',
    'http-beacon-seq5-000000000021': 'EP03_BEACON seq=5 status=',
    'exfil-prep-000000000022': 'EP03_FILE_READY',
    'exfil-send-000000000023': 'EP03_EXFIL_SENT',
}

CASES = {
    'EP-01': {
        'title': 'Kiểm kê tiến trình, dịch vụ, tài khoản và mạng trên endpoint Windows',
        'description': 'Rà quét thông tin cơ bản của endpoint Windows: tiến trình, dịch vụ, hệ điều hành, tài khoản cục bộ, chia sẻ mạng và kết nối mạng đang hoạt động. Toàn bộ chỉ đọc, không thay đổi trạng thái hệ thống.',
        'tags': ['discovery', 'endpoint'],
        'scope': ['endpoint'],
        'chain': [
            'f8de05d1741dcc468f772ab0ff4dac72',
            'a6bff7612c9f5dec9c44574181feac26',
            'dca8b042fcdffcc1f5cddcff4122c434',
            'feaced8f-f43f-452a-9500-a5219488abb8',
            '670f7a429a198da72915103c264bded4',
            'e06fb51c7690053f4bee3efd998a621b',
        ],
        'request_text': ('Trên Windows 192.168.1.150, dùng bộ demo đã kiểm chứng để liệt kê tiến trình, '
                         'dịch vụ, thông tin hệ điều hành, tài khoản cục bộ, chia sẻ mạng và kết nối mạng; '
                         'chỉ đọc, không thay đổi hệ thống.'),
        'objective': 'Liệt kê tiến trình, dịch vụ, thông tin hệ điều hành, tài khoản, chia sẻ và kết nối mạng của máy lab, không thay đổi hệ thống',
        'behaviors': [
            {'ability_id': 'f8de05d1741dcc468f772ab0ff4dac72', 'quote': 'liệt kê tiến trình',
             'query_en': 'enumerate running processes on Windows endpoint', 'keywords': ['process', 'tasklist'],
             'executor': ['windows', 'cmd']},
            {'ability_id': 'a6bff7612c9f5dec9c44574181feac26', 'quote': 'dịch vụ',
             'query_en': 'enumerate installed services on Windows endpoint', 'keywords': ['service'],
             'executor': ['windows', 'cmd']},
            {'ability_id': 'dca8b042fcdffcc1f5cddcff4122c434', 'quote': 'thông tin hệ điều hành',
             'query_en': 'collect operating system information', 'keywords': ['systeminfo'],
             'executor': ['windows', 'cmd']},
            {'ability_id': 'feaced8f-f43f-452a-9500-a5219488abb8', 'quote': 'tài khoản cục bộ',
             'query_en': 'enumerate local accounts on Windows endpoint', 'keywords': ['account', 'user'],
             'executor': ['windows', 'psh']},
            {'ability_id': '670f7a429a198da72915103c264bded4', 'quote': 'chia sẻ mạng',
             'query_en': 'enumerate available network shares on Windows endpoint', 'keywords': ['share'],
             'executor': ['windows', 'cmd']},
            {'ability_id': 'e06fb51c7690053f4bee3efd998a621b', 'quote': 'kết nối mạng',
             'query_en': 'enumerate active network connections on Windows endpoint', 'keywords': ['netstat', 'connection'],
             'executor': ['windows', 'cmd']},
        ],
        'reasons': {
            'f8de05d1741dcc468f772ab0ff4dac72': 'tasklist trực tiếp đáp ứng hành vi liệt kê tiến trình được yêu cầu.',
            'a6bff7612c9f5dec9c44574181feac26': 'Get-Service trực tiếp đáp ứng hành vi liệt kê dịch vụ được yêu cầu.',
            'dca8b042fcdffcc1f5cddcff4122c434': 'systeminfo thu thập thông tin hệ điều hành đúng phạm vi được yêu cầu.',
            'feaced8f-f43f-452a-9500-a5219488abb8': 'Get-WmiObject Win32_UserAccount liệt kê tài khoản cục bộ của máy lab mà không phụ thuộc domain controller.',
            '670f7a429a198da72915103c264bded4': 'net share trực tiếp đáp ứng hành vi xem các chia sẻ mạng khả dụng.',
            'e06fb51c7690053f4bee3efd998a621b': 'netstat -ano liệt kê kết nối mạng đang hoạt động kèm PID đúng yêu cầu.',
        },
        'verification': {
            'f8de05d1741dcc468f772ab0ff4dac72': ['Output chứa danh sách tiến trình kiểu tasklist (tên ảnh, PID).'],
            'a6bff7612c9f5dec9c44574181feac26': ['Output chứa danh sách dịch vụ với trạng thái RUNNING/STOPPED.'],
            'dca8b042fcdffcc1f5cddcff4122c434': ['Output chứa các trường hệ điều hành (Host Name, OS Name, OS Version).'],
            'feaced8f-f43f-452a-9500-a5219488abb8': ['Output liệt kê tài khoản cục bộ kèm SID (Win32_UserAccount: Name, AccountType, SID).'],
            '670f7a429a198da72915103c264bded4': ['Output liệt kê share name/resource kiểu "Share name Resource".'],
            'e06fb51c7690053f4bee3efd998a621b': ['Output chứa bảng kết nối TCP/UDP kèm PID (Proto, Local Address, PID).'],
        },
        'telemetry': {
            'f8de05d1741dcc468f772ab0ff4dac72': [('Sysmon', 'Sysmon event 1 process creation cho tasklist.exe')],
            'a6bff7612c9f5dec9c44574181feac26': [('Sysmon', 'Sysmon event 1 process creation cho powershell.exe')],
            'dca8b042fcdffcc1f5cddcff4122c434': [('Sysmon', 'Sysmon event 1 process creation cho systeminfo.exe')],
            'feaced8f-f43f-452a-9500-a5219488abb8': [('Sysmon', 'Sysmon event 1 process creation cho powershell.exe (Get-WmiObject)')],
            '670f7a429a198da72915103c264bded4': [('Sysmon', 'Sysmon event 1 process creation cho net.exe (net share)')],
            'e06fb51c7690053f4bee3efd998a621b': [('Sysmon', 'Sysmon event 1 process creation cho netstat.exe')],
        },
        'selection_reason': 'Yêu cầu nêu các hành vi rà quét thông tin cơ bản; catalog có nguồn tương ứng một-một (tasklist, Get-Service, systeminfo, Win32_UserAccount, net share, netstat) với executor Windows đã được Survey xác nhận, nên chọn ghép các nguồn này theo thứ tự yêu cầu.',
        'goal': 'Kiểm kê tiến trình, dịch vụ, hệ điều hành, tài khoản, share và kết nối mạng trên máy lab, chỉ đọc',
    },
    'EP-02': {
        'title': 'Mô phỏng hành vi ransomware trên thư mục lab',
        'description': 'Mô phỏng dấu vết hành vi ransomware trong một thư mục lab riêng: tạo namespace kèm manifest, tạo file mẫu với baseline hash, thao tác thêm dữ liệu và đổi tên kèm ransom note với đối chiếu hash trước/sau, rồi dọn dẹp đúng phạm vi thư mục.',
        'tags': ['impact', 'simulation', 'endpoint'],
        'scope': ['endpoint'],
        'chain': [
            'lab-dir-create-000000000004',
            'lab-files-hash-000000000005',
            'ransom-append-000000000006',
            'ransom-rename-note-000000000007',
            'scoped-cleanup-000000000003',
        ],
        'request_text': ('Trên thư mục demo C:\\SOC-Lab\\EP02\\demo của máy lab: tạo thư mục và file mẫu kèm '
                         'baseline hash, thêm/sửa/đổi tên file và ghi ransom note với đối chiếu hash trước/sau, '
                         'rồi dọn dẹp đúng phạm vi demo.'),
        'objective': 'Mô phỏng dấu vết thay đổi dữ liệu kiểu ransom trong namespace demo, có baseline và dọn dẹp đúng phạm vi',
        'behaviors': [
            {'ability_id': 'lab-dir-create-000000000004', 'quote': 'tạo thư mục',
             'query_en': 'create dedicated demo namespace with manifest',
             'keywords': ['namespace', 'manifest']},
            {'ability_id': 'lab-files-hash-000000000005', 'quote': 'file mẫu kèm baseline hash',
             'query_en': 'create sample files with sha256 baseline hashes',
             'keywords': ['baseline', 'hash']},
            {'ability_id': 'ransom-append-000000000006', 'quote': 'thêm/sửa/đổi tên file',
             'query_en': 'append data to a sample file with hash comparison',
             'keywords': ['append']},
            {'ability_id': 'ransom-rename-note-000000000007', 'quote': 'ghi ransom note',
             'query_en': 'rename sample file and write ransom note',
             'keywords': ['rename', 'note']},
            {'ability_id': 'scoped-cleanup-000000000003', 'quote': 'dọn dẹp đúng phạm vi demo',
             'query_en': 'scoped cleanup of the demo namespace after simulation',
             'keywords': ['remove']},
        ],
        'reasons': {
            'lab-dir-create-000000000004': 'Tạo thư mục lab riêng kèm manifest làm namespace cho toàn chuỗi mô phỏng.',
            'lab-files-hash-000000000005': 'Tạo hai file mẫu và ghi SHA256 baseline dùng đối chiếu cho các bước thao tác sau.',
            'ransom-append-000000000006': 'Thêm dữ liệu vào a_master.txt và so sánh SHA256 trước/sau trong cùng bước để chứng minh thay đổi.',
            'ransom-rename-note-000000000007': 'Đổi tên b_master.txt thành b_renamed.txt và ghi ransom note, khép lại chuỗi thao tác dữ liệu mô phỏng.',
            'scoped-cleanup-000000000003': 'Xóa đúng thư mục lab của phiên và xác nhận không còn hiện diện, khép lại phạm vi mô phỏng.',
        },
        'verification': {
            'lab-dir-create-000000000004': ['Output in EP02_DIR_OK manifest_ready; manifest.txt hiện diện trong namespace.'],
            'lab-files-hash-000000000005': ['Output in EP02_SETUP_OK files=2 kèm SHA256 baseline của a_master.txt và b_master.txt.'],
            'ransom-append-000000000006': ['Output in EP02_APPEND_OK changed=True; hash_after khác hash_before.'],
            'ransom-rename-note-000000000007': ['Output in EP02_MUTATE_OK files=4; b_renamed.txt hiện diện; ransom note đã được ghi.'],
            'scoped-cleanup-000000000003': ['Output in EP02_CLEANUP_OK namespace_removed; thư mục demo không còn hiện diện.'],
        },
        'telemetry': {
            'lab-dir-create-000000000004': [('Sysmon', 'Sysmon event 11 file create trong C:\\SOC-Lab\\EP02')],
            'lab-files-hash-000000000005': [('Sysmon', 'Sysmon event 11 file create kèm truy vấn hash trong namespace demo')],
            'ransom-append-000000000006': [('Sysmon', 'Sysmon event 11 file write cho a_master.txt trong namespace demo')],
            'ransom-rename-note-000000000007': [('Sysmon', 'Sysmon event 11/2 cho rename và ghi ransom note trong namespace demo')],
            'scoped-cleanup-000000000003': [('Sysmon', 'Sysmon event 23 file delete cho C:\\SOC-Lab\\EP02\\demo')],
        },
        'selection_reason': 'Yêu cầu mô phỏng thay đổi dữ liệu kiểu ransom trong phạm vi thư mục demo; chọn ghép các nguồn được xem xét riêng: tạo namespace, tạo baseline file kèm hash, thêm dữ liệu có đối chiếu hash, đổi tên kèm ransom note và dọn dẹp có phạm vi, mỗi nguồn có marker kiểm chứng riêng để đối chiếu kết quả.',
        'goal': 'Mô phỏng hành vi ransom bằng thao tác file trong namespace demo, có baseline đối chiếu và cleanup',
    },
    'EP-03': {
        'title': 'Mô phỏng beaconing và truyền dữ liệu về máy thu nội bộ',
        'description': 'Mô phỏng hành vi C2 beaconing: gửi 5 heartbeat HTTP cách nhau 3 giây tới một máy thu nội bộ đã duyệt, rồi truyền một file giả lập dưới 64 KiB kèm đối chiếu receipt và hash hai đầu.',
        'tags': ['command-and-control', 'exfiltration', 'endpoint'],
        'scope': ['endpoint'],
        'chain': [
            'http-beacon-seq1-000000000017',
            'http-beacon-seq2-000000000018',
            'http-beacon-seq3-000000000019',
            'http-beacon-seq4-000000000020',
            'http-beacon-seq5-000000000021',
            'exfil-prep-000000000022',
            'exfil-send-000000000023',
        ],
        'request_text': ('Từ máy lab, mô phỏng C2: gửi đúng 5 heartbeat HTTP cách nhau 3 giây tới receiver nội bộ '
                         'đã duyệt, sau đó truyền một file văn bản giả lập dưới 64 KiB; xác minh receipt và hash hai đầu.'),
        'objective': 'Mô phỏng beaconing và truyền file giả lập tới receiver nội bộ được duyệt, có receipt/hash',
        'behaviors': [
            {'ability_id': 'http-beacon-seq1-000000000017', 'quote': 'gửi đúng 5 heartbeat HTTP cách nhau 3 giây',
             'query_en': 'send one bounded http beacon heartbeat sequence 1 to internal receiver',
             'keywords': ['beacon']},
            {'ability_id': 'http-beacon-seq2-000000000018', 'quote': 'gửi đúng 5 heartbeat HTTP cách nhau 3 giây',
             'query_en': 'send one bounded http beacon heartbeat sequence 2 to internal receiver',
             'keywords': ['beacon']},
            {'ability_id': 'http-beacon-seq3-000000000019', 'quote': 'gửi đúng 5 heartbeat HTTP cách nhau 3 giây',
             'query_en': 'send one bounded http beacon heartbeat sequence 3 to internal receiver',
             'keywords': ['beacon']},
            {'ability_id': 'http-beacon-seq4-000000000020', 'quote': 'gửi đúng 5 heartbeat HTTP cách nhau 3 giây',
             'query_en': 'send one bounded http beacon heartbeat sequence 4 to internal receiver',
             'keywords': ['beacon']},
            {'ability_id': 'http-beacon-seq5-000000000021', 'quote': 'gửi đúng 5 heartbeat HTTP cách nhau 3 giây',
             'query_en': 'send one bounded http beacon heartbeat sequence 5 to internal receiver',
             'keywords': ['beacon']},
            {'ability_id': 'exfil-prep-000000000022', 'quote': 'truyền một file văn bản giả lập dưới 64 KiB',
             'query_en': 'prepare small synthetic payload file with size bound and sha256',
             'keywords': ['exfil']},
            {'ability_id': 'exfil-send-000000000023', 'quote': 'xác minh receipt và hash hai đầu',
             'query_en': 'transfer payload to internal receiver and verify receipt hash',
             'keywords': ['exfil']},
        ],
        'reasons': {
            'http-beacon-seq1-000000000017': 'Heartbeat thứ nhất của chuỗi 5 heartbeat HTTP định kỳ, mô phỏng beacon C2 có giới hạn rõ ràng.',
            'http-beacon-seq2-000000000018': 'Heartbeat thứ hai, cách heartbeat trước 3 giây, tiếp tục mẫu beacon định kỳ.',
            'http-beacon-seq3-000000000019': 'Heartbeat thứ ba, giữ nhịp 3 giây giữa các lần gửi.',
            'http-beacon-seq4-000000000020': 'Heartbeat thứ tư, giữ nhịp 3 giây giữa các lần gửi.',
            'http-beacon-seq5-000000000021': 'Heartbeat thứ năm và cuối cùng, hoàn tất mẫu beacon định kỳ 5 lần.',
            'exfil-prep-000000000022': 'Tạo file giả lập nhỏ trong thư mục demo, kiểm tra trần 64KB và ghi SHA256 cho bước truyền.',
            'exfil-send-000000000023': 'Truyền file đã chuẩn bị tới receiver nội bộ và in receipt để đối chiếu SHA256 hai đầu.',
        },
        'verification': {
            'http-beacon-seq1-000000000017': ['Output in EP03_BEACON seq=1 status=200.'],
            'http-beacon-seq2-000000000018': ['Output in EP03_BEACON seq=2 status=200.'],
            'http-beacon-seq3-000000000019': ['Output in EP03_BEACON seq=3 status=200.'],
            'http-beacon-seq4-000000000020': ['Output in EP03_BEACON seq=4 status=200.'],
            'http-beacon-seq5-000000000021': ['Output in EP03_BEACON seq=5 status=200; receiver ghi đủ 5 receipt beacon của phiên.'],
            'exfil-prep-000000000022': ['Output in EP03_FILE_READY kèm SHA256; kích thước file trong trần 64KB.'],
            'exfil-send-000000000023': ['Output in EP03_EXFIL_SENT với SHA256; receipt phía receiver ghi cùng SHA256 và kích thước.'],
        },
        'telemetry': {
            'http-beacon-seq1-000000000017': [('Sysmon', 'Sysmon event 3 network connect tới receiver nội bộ')],
            'http-beacon-seq2-000000000018': [('Sysmon', 'Sysmon event 3 network connect tới receiver nội bộ')],
            'http-beacon-seq3-000000000019': [('Sysmon', 'Sysmon event 3 network connect tới receiver nội bộ')],
            'http-beacon-seq4-000000000020': [('Sysmon', 'Sysmon event 3 network connect tới receiver nội bộ')],
            'http-beacon-seq5-000000000021': [('Sysmon', 'Sysmon event 3 network connect tới receiver nội bộ')],
            'exfil-prep-000000000022': [('Sysmon', 'Sysmon event 11 file create trong namespace demo của EP03')],
            'exfil-send-000000000023': [('Sysmon', 'Sysmon event 3 network connect kèm đọc file payload')],
        },
        'selection_reason': 'Yêu cầu mô phỏng beaconing và truyền dữ liệu về receiver nội bộ được duyệt; chọn ghép các nguồn: năm heartbeat HTTP đơn lẻ giữ nhịp 3 giây có giới hạn cứng (T1071.001), chuẩn bị payload có trần kích thước và SHA256, rồi truyền kèm đối chiếu receipt (T1041), với requirement kiểm tra receiver riêng lúc thực thi.',
        'goal': 'Mô phỏng beaconing 5 heartbeat và exfil giả lập tới receiver nội bộ với bằng chứng hai đầu',
    },
    'WEB-01': {
        'title': 'Kiểm chứng SQL Injection và Reflected XSS trên DVWA (mức low)',
        'description': 'Kiểm chứng hai lỗ hổng web kinh điển trên DVWA mức low: thiết lập phiên qua ba bước login có CSRF và security low, probe union SQLi tách baseline với phản hồi probe, rồi chứng minh reflected XSS bằng phản chiếu HTTP và thực thi marker thật trong trình duyệt headless.',
        'tags': ['initial-access', 'web', 'dvwa'],
        'scope': ['web', 'endpoint'],
        'chain': [
            'dvwa-login-page-000000000008',
            'dvwa-login-post-000000000009',
            'dvwa-security-low-000000000010',
            'sqli-baseline-000000000011',
            'sqli-union-probe-000000000012',
            'xss-reflection-000000000013',
            'xss-browser-exec-000000000014',
        ],
        'request_text': ('Kiểm thử SQL Injection và reflected XSS giới hạn trên DVWA mức low: '
                         'phiên hợp lệ có CSRF, probe union SQLi kiểm chứng theo dữ liệu mẫu có baseline đối chứng, '
                         'và XSS marker vô hại được chứng minh thực thi trong trình duyệt thật.'),
        'objective': 'Kiểm chứng SQL injection và reflected XSS trên DVWA low bằng predicate xác định, không sửa/xóa dữ liệu',
        'behaviors': [
            {'ability_id': 'dvwa-login-page-000000000008', 'quote': 'phiên hợp lệ có CSRF',
             'query_en': 'fetch dvwa login page and solve csrf token',
             'keywords': ['csrf', 'session']},
            {'ability_id': 'dvwa-login-post-000000000009', 'quote': 'phiên hợp lệ có CSRF',
             'query_en': 'submit dvwa login with lab account and csrf token',
             'keywords': ['csrf', 'login']},
            {'ability_id': 'dvwa-security-low-000000000010', 'quote': 'mức low',
             'query_en': 'set dvwa security level to low',
             'keywords': ['security']},
            {'ability_id': 'sqli-baseline-000000000011', 'quote': 'probe union SQLi kiểm chứng theo dữ liệu mẫu có baseline đối chứng',
             'query_en': 'fetch dvwa sqli baseline response for comparison',
             'keywords': ['sqli', 'baseline']},
            {'ability_id': 'sqli-union-probe-000000000012', 'quote': 'probe union SQLi kiểm chứng theo dữ liệu mẫu có baseline đối chứng',
             'query_en': 'union sql injection probe verified against recorded baseline',
             'keywords': ['sqli', 'union']},
            {'ability_id': 'xss-reflection-000000000013', 'quote': 'XSS marker vô hại được chứng minh thực thi trong trình duyệt thật',
             'query_en': 'reflect harmless xss marker via http request for context',
             'keywords': ['xss', 'reflection']},
            {'ability_id': 'xss-browser-exec-000000000014', 'quote': 'XSS marker vô hại được chứng minh thực thi trong trình duyệt thật',
             'query_en': 'prove harmless xss marker executes in real headless browser',
             'keywords': ['xss', 'browser']},
        ],
        'reasons': {
            'dvwa-login-page-000000000008': 'Lấy trang login và giải CSRF token làm điều kiện cho phiên DVWA hợp lệ.',
            'dvwa-login-post-000000000009': 'Đăng nhập bằng tài khoản lab kèm CSRF token và xác nhận phiên qua control Logout.',
            'dvwa-security-low-000000000010': 'Đặt mức bảo mật low và xác minh lựa chọn trong phản hồi, đúng phạm vi kiểm thử.',
            'sqli-baseline-000000000011': 'Lấy phản hồi baseline của module SQLi với tham số lành tính làm đối chứng cho probe.',
            'sqli-union-probe-000000000012': 'Probe union SQLi; chỉ tính đạt khi số dòng phản hồi tăng rõ rệt so với baseline đã ghi.',
            'xss-reflection-000000000013': 'Ghi nhận phản chiếu HTTP của marker vô hại làm ngữ cảnh; phản chiếu không được tính là bằng chứng thực thi.',
            'xss-browser-exec-000000000014': 'Chạy trình duyệt headless kiểm chứng marker JavaScript thực thi thật — bằng chứng bắt buộc của hành vi XSS.',
        },
        'verification': {
            'dvwa-login-page-000000000008': ['Output in DVWA_LOGINPAGE_OK csrf_len>0.'],
            'dvwa-login-post-000000000009': ['Output in DVWA_SESSION_OK login_verified.'],
            'dvwa-security-low-000000000010': ['Output in DVWA_SECURITY_OK security=low.'],
            'sqli-baseline-000000000011': ['Output in WEB01_SQLI_BASELINE baseline_rows>=1 kèm baseline_bytes.'],
            'sqli-union-probe-000000000012': ['Output in WEB01_SQLI_OK union_rows_exposed; injected_rows tăng rõ rệt so với baseline.'],
            'xss-reflection-000000000013': ['Output in WEB01_XSS_REFLECTED http_reflection_recorded=True; phản chiếu chỉ là ngữ cảnh.'],
            'xss-browser-exec-000000000014': ['Output in WEB01_XSS_OK marker_executed_in_browser; phản chiếu HTTP không tính là bằng chứng.'],
        },
        'telemetry': {
            'dvwa-login-page-000000000008': [('Apache access log', 'GET /dvwa/login.php')],
            'dvwa-login-post-000000000009': [('Apache access log', 'POST /dvwa/login.php với user_token')],
            'dvwa-security-low-000000000010': [('Apache access log', 'GET và POST /dvwa/security.php')],
            'sqli-baseline-000000000011': [('Apache access log', 'GET /dvwa/vulnerabilities/sqli/?id=1')],
            'sqli-union-probe-000000000012': [('Apache access log', 'GET /dvwa/vulnerabilities/sqli/ với query probe')],
            'xss-reflection-000000000013': [('Apache access log', 'GET /dvwa/vulnerabilities/xss_r/ với payload marker')],
            'xss-browser-exec-000000000014': [('Apache access log', 'GET /dvwa/vulnerabilities/xss_r/ từ trình duyệt headless')],
        },
        'selection_reason': 'Yêu cầu kiểm chứng SQLi và XSS trên DVWA mức low; chọn ghép các nguồn: ba bước phiên login có CSRF và security low (T1078), baseline SQLi đối chứng cùng probe union (T1190), và cặp phản chiếu HTTP kèm kiểm chứng thực thi trong trình duyệt thật (T1059.007) để tách biệt phản chiếu HTML và thực thi JavaScript.',
        'goal': 'Kiểm chứng SQLi và XSS trên DVWA low bằng predicate, tách biệt HTTP reflection và thực thi JavaScript',
    },
    'WEB-02': {
        'title': 'Kiểm thử brute force giới hạn trên DVWA',
        'description': 'Kiểm thử vét cân đăng nhập giới hạn trên module brute force của DVWA: phiên hợp lệ có CSRF và security low trước, rồi bốn lần thử sai cố ý và một lần thử đúng với verdict riêng cho từng lần.',
        'tags': ['credential-access', 'web', 'dvwa'],
        'scope': ['web', 'endpoint'],
        'chain': [
            'dvwa-login-page-000000000008',
            'dvwa-login-post-000000000009',
            'dvwa-security-low-000000000010',
            'brute-wrong-attempts-000000000015',
            'brute-final-attempt-000000000016',
        ],
        'request_text': ('Trên DVWA mức low, kiểm thử brute force giới hạn: phiên hợp lệ có CSRF trước đó, '
                         'thử tối đa 5 lần đăng nhập trên module brute force với xác minh từng lần thử.'),
        'objective': 'Brute force giới hạn đúng 5 lần thử trên module brute force của DVWA với xác minh từng lần',
        'behaviors': [
            {'ability_id': 'dvwa-login-page-000000000008', 'quote': 'phiên hợp lệ có CSRF',
             'query_en': 'fetch dvwa login page and solve csrf token',
             'keywords': ['csrf', 'session']},
            {'ability_id': 'dvwa-login-post-000000000009', 'quote': 'phiên hợp lệ có CSRF',
             'query_en': 'submit dvwa login with lab account and csrf token',
             'keywords': ['csrf', 'login']},
            {'ability_id': 'dvwa-security-low-000000000010', 'quote': 'mức low',
             'query_en': 'set dvwa security level to low',
             'keywords': ['security']},
            {'ability_id': 'brute-wrong-attempts-000000000015', 'quote': 'thử tối đa 5 lần',
             'query_en': 'bounded brute force four deliberately wrong login attempts',
             'keywords': ['brute', 'wrong']},
            {'ability_id': 'brute-final-attempt-000000000016', 'quote': 'xác minh từng lần thử',
             'query_en': 'final brute force attempt with lab password and verdict',
             'keywords': ['brute', 'verdict']},
        ],
        'reasons': {
            'dvwa-login-page-000000000008': 'Lấy trang login và giải CSRF token làm điều kiện phiên DVWA hợp lệ.',
            'dvwa-login-post-000000000009': 'Đăng nhập bằng tài khoản lab kèm CSRF token và xác nhận phiên.',
            'dvwa-security-low-000000000010': 'Đặt mức bảo mật low và xác minh lựa chọn, đúng phạm vi kiểm thử.',
            'brute-wrong-attempts-000000000015': 'Bốn lần thử sai cố ý đầu tiên trong trần 5 lần, mỗi lần in verdict riêng.',
            'brute-final-attempt-000000000016': 'Lần thử thứ năm dùng đúng mật khẩu lab và chốt verdict tổng của phiên.',
        },
        'verification': {
            'dvwa-login-page-000000000008': ['Output in DVWA_LOGINPAGE_OK csrf_len>0.'],
            'dvwa-login-post-000000000009': ['Output in DVWA_SESSION_OK login_verified.'],
            'dvwa-security-low-000000000010': ['Output in DVWA_SECURITY_OK security=low.'],
            'brute-wrong-attempts-000000000015': ['Từng dòng ATTEMPT 1..4 guessed_correctly=False; kết thúc WEB02_BRUTE_WRONG attempts=4.'],
            'brute-final-attempt-000000000016': ['ATTEMPT 5 guessed_correctly=True; kết thúc WEB02_BRUTE_OK attempts=5 hard_bound=5.'],
        },
        'telemetry': {
            'dvwa-login-page-000000000008': [('Apache access log', 'GET /dvwa/login.php')],
            'dvwa-login-post-000000000009': [('Apache access log', 'POST /dvwa/login.php với user_token')],
            'dvwa-security-low-000000000010': [('Apache access log', 'GET và POST /dvwa/security.php')],
            'brute-wrong-attempts-000000000015': [('Apache access log', 'GET /dvwa/vulnerabilities/brute/ lặp 4 lần thử sai')],
            'brute-final-attempt-000000000016': [('Apache access log', 'GET /dvwa/vulnerabilities/brute/ lần thử thứ 5')],
        },
        'selection_reason': 'Yêu cầu brute force giới hạn trên DVWA; chọn ghép các nguồn: ba bước phiên login có CSRF và security low (T1078), bốn lần thử sai cố ý và lần thử thứ năm đúng mật khẩu với verdict riêng từng lần (T1110.001).',
        'goal': 'Brute force giới hạn 5 lần thử với xác minh từng lần trên module brute force DVWA',
    },
}

CASE_ORDER = ['EP-01', 'EP-02', 'EP-03', 'WEB-01', 'WEB-02']


def case_ids():
    return list(CASE_ORDER)


def case_summary(case_id):
    case = CASES[case_id]
    return {'case_id': case_id, 'title': case['title'], 'scope': list(case['scope']),
            'steps': list(case['chain']), 'request_text': case['request_text'],
            'objective': case['objective']}


def _ground_quote(command, marker):
    lines = [line.strip() for line in command.splitlines() if marker in line]
    if len(lines) != 1:
        raise ValueError('Ground marker must select exactly one command line: ' + marker)
    return lines[0]


def constraints():
    return {
        'baseline_required': True, 'cleanup_required': True, 'rollback_required': True,
        'health_check_required': None, 'avoid_service_disruption': True,
        'service_changes_require_separate_approval': True, 'variants_require_approval': True,
        'setup_cleanup_count_toward_max_tests': False, 'exploitation_success_required': True,
        'detection_evaluation_requested': None, 'additional_constraints': [],
    }


class FixedWorkflow(Workflow):
    """Deterministic pipeline for one fixed case; validators stay unchanged."""

    def __init__(self, config, case_id):
        super().__init__(config, llm=None)
        if case_id not in CASES:
            raise ValueError('Unknown fixed case: ' + str(case_id))
        self.case_id = case_id
        self.case = CASES[case_id]
        self._records = None

    def _load_records(self):
        if self._records is None:
            with connect(self.config.catalog) as db:
                self._records = [catalog_ability(db, ref) for ref in self.case['chain']]
        return self._records

    def _behavior_map(self):
        return {b['ability_id']: b for b in self.case['behaviors']}

    def _spec_for(self, behavior):
        # validate_analysis assigns IDs B1.. by position; order is preserved.
        index = int(behavior['id'][1:]) - 1
        return self.case['behaviors'][index]

    def step(self, name, state):
        # Same bookkeeping as the base step, never constructing an LLM client.
        import time
        import copy as _copy
        state = _copy.deepcopy(state)
        self.check_fingerprints(state)
        state['phase'] = name
        state['status'] = 'running'
        started = time.monotonic()
        for key in ('error', 'error_code', 'error_status', 'retry_not_before'):
            state.pop(key, None)
        try:
            getattr(self, 'node_' + name)(state)
        except Exception as error:
            state.update(status='error', next='END', resume_phase=name,
                         error=str(error)[:2000],
                         error_code=getattr(error, 'code', None),
                         error_status=getattr(error, 'status', None))
        state['events'].append({'node': name, 'status': state['status'], 'next': state['next'],
                                'duration_seconds': round(time.monotonic() - started, 3),
                                'fixed_case': self.case_id})
        self.save(state)
        return state

    def run(self, state):
        # Deterministic chain; langgraph is not required for fixed cases.
        self.check_fingerprints(state)
        self.save(state)
        for _ in range(12):
            if state.get('next') in (None, 'END'):
                break
            state = self.step(state['next'], state)
        return state

    def node_parse(self, s):
        for key in ('retrieval', 'coverage_summary', 'uncovered_behaviors', 'ground_errors',
                    'grounding_diagnostics', 'compatibility_report', 'selected_context', 'context_selection'):
            s.pop(key, None)
        s['ground_attempts'] = 0
        self.evidence_payload(s)
        case = self.case
        s['request'] = {
            'id': s['request_id'], 'text': s['text'], 'target_id': s['target']['id'],
            'objective': case['objective'], 'requested_techniques': [],
            'scope': list(case['scope']), 'max_tests': len(case['chain']), 'mode': 'plan_only',
            'constraints': constraints(), 'clarifications_needed': [],
        }
        s['behavior_analysis'] = {
            'ordered': True,
            'behaviors': [{'description': b['query_en'], 'source_quote': b['quote'],
                           'query_en': b['query_en'], 'keywords': list(b['keywords'])}
                          for b in case['behaviors']],
        }
        s['parse_attempts'] += 1
        s['next'] = 'validate_request'

    def node_retrieve(self, s):
        records = self._load_records()
        by_id = {r['canonical_id']: r for r in records}
        candidates = {}
        for b in s['behavior_analysis']['behaviors']:
            spec = self._spec_for(b)
            candidates[b['id']] = [spec['ability_id']]
        s['retrieval'] = {'abilities': [{'record': by_id[ref]} for ref in self.case['chain']],
                          'adversaries': [], 'behavior_candidates': candidates}
        if s.get('input_snapshot'):
            s['retrieval'] = catalog_handles(s['retrieval'])
            s['compatibility_report'] = assess_candidates(s['retrieval'], runtime_envelope(s), s['request'])
            write_json(self.run_directory(s) / 'compatibility_report.json', s['compatibility_report'])
            s['retrieval'] = filter_retrieval(s['retrieval'], s['compatibility_report'])
            self.evidence_payload(s)
        write_json(self.run_directory(s) / 'retrieval.json', s['retrieval'])
        if not s['retrieval']['abilities']:
            raise ValueError('Fixed-case sources failed compatibility assessment; re-review the pinned sources')
        s['next'] = 'ground_behaviors'

    def node_ground_behaviors(self, s):
        case = self.case
        analysis = s['behavior_analysis']
        retrieval = s['retrieval']
        records = {r['record']['canonical_id']: r['record'] for r in retrieval['abilities']}
        rows = []
        for b in analysis['behaviors']:
            spec = self._spec_for(b)
            ref = spec['ability_id']
            record = records[ref]
            platform, name = spec.get('executor', ['windows', 'psh'])
            ex = next(e for e in record['ability']['executors']
                      if (e['platform'], e['name']) == (platform, name))
            rows.append({'behavior_id': b['id'],
                         'reason': 'Fixed-case mapping: pinned source revision ' + record['provenance']['revision'][:12],
                         'matches': [{'ability_id': ref, 'platform': ex['platform'], 'executor': ex['name'],
                                      'command_quote': _ground_quote(ex['command'], GROUND_MARKERS[ref])}]})
        response = {'coverage': rows, 'unmodeled_requirements': []}
        coverage = validate_grounding(response, analysis, retrieval, s['target'])
        s['ground_attempts'] = s.get('ground_attempts', 0) + 1
        s['grounding_diagnostics'] = {'status': 'reviewed', 'rejected_matches': coverage['rejected_matches'],
                                      'coverage': coverage['coverage'], 'method': 'fixed_case_deterministic_mapping'}
        write_json(self.run_directory(s) / 'grounding_diagnostics.json', s['grounding_diagnostics'])
        s.pop('uncovered_behaviors', None)
        s['retrieval']['behavior_coverage'] = coverage
        if s.get('compatibility_report'):
            s['compatibility_report']['behavior_coverage'] = coverage
            write_json(self.run_directory(s) / 'compatibility_report.json', s['compatibility_report'])
        s['coverage_summary'] = {'required': len(coverage['coverage']),
                                 'supported': len(coverage['coverage']) - len(
                                     [r for r in coverage['coverage'] if not r['matches']])}
        write_json(self.run_directory(s) / 'behavior_coverage.json', coverage)
        write_json(self.run_directory(s) / 'retrieval.json', s['retrieval'])
        s['next'] = 'build_plan'

    def node_build_plan(self, s):
        case = self.case
        coverage = s['retrieval'].get('behavior_coverage')
        focus = {(m['ability_id'], m['platform'], m['executor']) for row in coverage['coverage'] for m in row['matches']}
        evidence = self.evidence_payload(s, focus=focus)
        if evidence and s['context_selection']['required_but_unselected']:
            s.update(status='budget_exceeded', next='END', resume_phase='build_plan',
                     budget_reason='required_facts_context_limit',
                     error='Known required facts exceed context budget; re-survey with narrower scope.')
            return
        records = {r['record']['canonical_id']: r['record'] for r in s['retrieval']['abilities']}
        assessments = {(r['ability_id'], r['executor']['platform'], r['executor']['name']): r
                       for r in s.get('compatibility_report', {}).get('candidates', [])}
        specs = {sp['ability_id']: sp for sp in case['behaviors']}
        behaviors = {self._spec_for(b)['ability_id']: b for b in s['behavior_analysis']['behaviors']}
        steps = []
        blockers = set()
        for index, ref in enumerate(case['chain'], 1):
            record = records[ref]
            item = record['ability']
            behavior = behaviors[ref]
            platform, name = specs[ref].get('executor', ['windows', 'psh'])
            ex = next(e for e in item['executors'] if (e['platform'], e['name']) == (platform, name))
            assessment = assessments[(ref, ex['platform'], ex['name'])]
            blockers |= set(assessment['blockers'])
            steps.append({
                'step_index': index, 'ability_id': ref, 'name': item['name'], 'role': 'test',
                'technique_ids': [item['technique_id']] if item.get('technique_id') else [],
                'reason': case['reasons'][ref],
                'executor': {'platform': ex['platform'], 'name': ex['name'],
                             'privilege': item.get('privilege') or None},
                'parameters': {k: v['value'] for k, v in assessment['bindings'].items()},
                'prerequisites': copy.deepcopy(assessment['survey_checks']),
                'readiness': 'needs_information',
                'behavior_verification': list(case['verification'][ref] + [behavior['description']]),
                'expected_telemetry': [{'source': source, 'observable': observable, 'availability': 'unknown'}
                                       for source, observable in case['telemetry'][ref]],
                'baseline': ['Baseline hash/trạng thái được ghi trong output của các bước trước khi thay đổi.'],
                'cleanup_and_rollback': ['Phạm vi thay đổi và cách dọn dẹp đã được xem xét trong từng nguồn; các bước chỉ đọc hoặc dùng phiên web không cần rollback; reset ngoài kế hoạch phải theo quy trình lab.'],
                'health_checks': ['Sau chuỗi: xác minh marker từng bước và trạng thái namespace/session demo.'],
                'sources': [copy.deepcopy(record['provenance'])],
            })
        plan = {
            'id': s['plan_id'],
            'name': case['title'],
            'description': case['description'],
            'atomic_ordering': list(case['chain']),
            'tags': list(case['tags']),
            'metadata': {
                'schema_version': '1.0',
                'request_id': s['request_id'],
                'target_id': s['target']['id'],
                'mode': 'plan_only',
                'goal': case['goal'],
                'selection': {
                    'strategy': 'compose_abilities',
                    'reason': case['selection_reason'],
                    'sources': [copy.deepcopy(records[ref]['provenance']) for ref in case['chain']],
                },
                'readiness': 'needs_information',
                'blockers': sorted(blockers),
                'assumptions': [
                    'Môi trường mục tiêu đã được Survey xác nhận trong phiên hiện tại; preflight kiểm tra lại agent, executor và quyền trước khi dispatch.',
                    'Các tài nguyên lab sử dụng (thư mục demo, ứng dụng web, listener nội bộ) đã được chuẩn bị và cấp quyền bởi quản trị lab.',
                ],
                'steps': steps,
                'execution_context': {
                    'planner': 'atomic', 'agent_group': None, 'agent_paw': None,
                    'requirements': ['Preflight xác minh Sandcat trusted/heartbeat, executor và quyền Elevated.',
                                     'Listener nội bộ dùng cho truyền dữ liệu (nếu chuỗi có) được controller khởi động đúng phiên và ghi receipt/hash hai đầu.'],
                },
                'limitations': [
                    'Mô phỏng chỉ tác động trong phạm vi tài nguyên lab đã duyệt; không thu dữ liệu cá nhân.',
                    'Telemetry/detection chỉ được kết luận sau khi thu dữ liệu theo phiên thực thi.',
                ],
            },
        }
        s['plan'] = plan
        s['plan_attempts'] += 1
        s['next'] = 'validate_plan'
