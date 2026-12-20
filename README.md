# Đề tài 12 — Hệ thống đăng nhập tập trung OIDC/OAuth 2.0

Hệ thống mô phỏng đăng nhập tập trung cho doanh nghiệp TechCorp,
sử dụng Keycloak, OpenID Connect, OAuth 2.0, SSO/SLO và RBAC.

## 1. Thành phần hệ thống

|   Thành phần      |   Công nghệ   |        Địa chỉ        |

| Identity Provider | Keycloak 26.0 | http://localhost:8080 |
| App 1 - Portal    | FastAPI       | http://localhost:3001 |
| App 2 - Admin     | FastAPI       | http://localhost:3002 |

- Realm: enterprise-sso
- Access Token Lifespan: 120 giây
- SSO Session Idle Timeout: 30 phút

## 2. Yêu cầu môi trường

- Git
- Docker và Docker Compose
- Python 3.10 trở lên
- Windows: khuyến nghị Docker Desktop kết hợp WSL2 Ubuntu.
- Linux hoặc macOS: sử dụng Docker tương ứng.

Đảm bảo Docker đang hoạt động và các cổng 8080, 3001, 3002
không bị ứng dụng khác chiếm dụng.

## 3. Cài đặt và triển khai

### Bước 1: Tải mã nguồn

    git clone https://github.com/CodeNhuUncode/sso-oidc-project.git
    cd sso-oidc-project

Sử dụng nhánh chứa phiên bản hoàn thiện của dự án.

### Bước 2: Khởi tạo biến môi trường

Trên Ubuntu, WSL2 hoặc macOS:

    python3 scripts/init_env.py

Trên Windows PowerShell:

    py -3 scripts/init_env.py

Script tự động tạo file .env với 7 biến môi trường:

- KEYCLOAK_ADMIN_PASSWORD
- APP1_CLIENT_SECRET
- APP2_CLIENT_SECRET
- APP1_SESSION_SECRET
- APP2_SESSION_SECRET
- APP1_STATE_SECRET
- APP2_STATE_SECRET

Không cần sao chép file .env từ máy khác.
Script không ghi đè file .env đã tồn tại.

### Bước 3: Khởi động hệ thống

    docker compose config --quiet
    docker compose up --build -d

### Bước 4: Kiểm tra trạng thái

    docker compose ps
    docker compose logs --tail=50

Chờ Keycloak khởi động và import realm thành công.

### Bước 5: Truy cập hệ thống

- App 1: http://localhost:3001
- App 2: http://localhost:3002
- Keycloak: http://localhost:8080/admin/

Tài khoản quản trị Keycloak:
- Username: admin
- Password: xem biến KEYCLOAK_ADMIN_PASSWORD trong file .env.

## 4. Tài khoản kiểm thử

| Tài khoản | Mật khẩu | Vai trò |
|---|---|---|
| nv01 | 123456 | role_user |
| admin01 | 123456 | role_admin |

Các tài khoản trên chỉ phục vụ môi trường demo.

## 5. Chức năng chính

- Đăng nhập tập trung với OpenID Connect.
- Authorization Code Flow kết hợp PKCE S256.
- Đăng nhập một lần SSO giữa hai ứng dụng.
- Đăng xuất tập trung SLO thông qua Back-Channel Logout.
- Quản lý phiên phía máy chủ.
- Xác minh JWT bằng RS256 và JWKS.
- Kiểm tra issuer, audience, thời hạn và chữ ký token.
- Phân quyền truy cập dựa trên vai trò RBAC.

## 6. Phân quyền API

| API | role_user | role_admin |
|---|---|---|
| GET /api/reports | 200 | 200 |
| POST /api/system-config | 403 | 200 |
| GET /api/audit-logs | 403 | 200 |

Token không hợp lệ, hết hạn hoặc sai audience bị từ chối
với HTTP 401 Unauthorized.

Các API sử dụng dữ liệu nghiệp vụ mô phỏng.

## 7. Kiểm thử thủ công

| Mã | Nội dung | Kết quả kỳ vọng |
|---|---|---|
| TC01 | OIDC Discovery và JWKS | Trả về cấu hình và khóa công khai |
| TC02 | Đăng nhập App 1 | Hiển thị thông tin tài khoản |
| TC03 | Đồng bộ SSO sang App 2 | Không nhập lại mật khẩu |
| TC04 | Phân quyền role_user | 200 và 403 đúng quyền |
| TC05 | Token hết hạn hoặc sai audience | HTTP 401 |
| TC06 | Đăng xuất tập trung SLO | Hủy phiên tại cả hai App |
| TC07 | Phân quyền role_admin | Cả ba API trả về HTTP 200 |

Kiểm thử sai audience:
sao chép Access Token từ App 1, dán vào ô Access Token
trên App 2 và gọi API trước khi token hết hạn.

Kiểm thử token hết hạn:
chờ quá 120 giây rồi sử dụng lại Access Token cũ.

## 8. Kiểm thử tự động

### Linux, WSL2, macOS

    python3 -m venv .venv
    .venv/bin/python -m pip install -r requirements.txt
    .venv/bin/python -B -m unittest discover -s docs-and-tests -p 'test_security.py' -v

### Windows PowerShell

    py -3 -m venv .venv
    .\.venv\Scripts\python.exe -m pip install -r requirements.txt
    .\.venv\Scripts\python.exe -B -m unittest discover -s docs-and-tests -p "test_security.py" -v

Các kiểm thử sử dụng token RSA ký bằng khóa thử nghiệm và
mô phỏng token endpoint. Đây không phải kiểm thử E2E với
Keycloak thực tế.

## 9. Vận hành

Tạm dừng hệ thống:

    docker compose stop

Khởi động lại hệ thống đã triển khai:

    docker compose start

Cập nhật mã nguồn hai ứng dụng:

    docker compose up --build -d --no-deps app1-portal app2-admin

Xem nhật ký:

    docker compose logs --tail=100

## 10. Cấu trúc dự án

- app1-portal/: Ứng dụng cổng thông tin nhân viên.
- app2-admin/: Ứng dụng quản trị và API bảo vệ bằng RBAC.
- common/: Logic OIDC, quản lý phiên và giao diện dùng chung.
- idp-keycloak/: Cấu hình realm Keycloak.
- docs-and-tests/: Mã kiểm thử.
- scripts/: Công cụ khởi tạo môi trường.
- docker-compose.yml: Điều phối các container.
- requirements.txt: Danh sách thư viện Python.

## 11. Lưu ý bảo mật và giới hạn

- Không commit hoặc chia sẻ file .env.
- Không chia sẻ Access Token và khóa bí mật.
- Không xóa hoặc tạo lại .env khi Keycloak đang sử dụng
  các Client Secret hiện tại.
- Không tùy tiện xóa container Keycloak vì dữ liệu runtime
  chưa được cấu hình lưu trữ bền vững bằng volume riêng.
- Access Token đã phát hành có thể còn hiệu lực đến thời điểm exp
  ngay cả khi phiên đăng nhập đã bị hủy.
- Hệ thống sử dụng HTTP localhost và Keycloak development mode.
- Chưa triển khai HTTPS/TLS, WAF và Refresh Token Rotation.
- Sản phẩm phục vụ mục đích học tập, không phải production.

