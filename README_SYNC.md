# Tự động đồng bộ ứng dụng hệ thống Global từ máy chủ chính chủ Xiaomi (`sync-global-apps`)

Bộ công cụ thuần thư viện chuẩn Python 3.10+ (không cần `pip install`, không lệ thuộc bất kỳ trang bên thứ ba nào) tự động kiểm tra bản cập nhật mới nhất của cả **10 ứng dụng hệ thống Xiaomi bản Global** trực tiếp từ **2 nguồn chính chủ Xiaomi**:

1. **Xiaomi Global System App Updater (`https://global.market.xiaomi.com/apm/intl/`)** — lấy các bản cập nhật nóng hằng tuần (`Gallery`, `MediaEditor`, `HyperGalleryPlugin`, v.v.) trực tiếp từ CDN `*.market.xiaomi.com` kèm kiểm MD5 khớp từng byte và chuyển gương dự phòng tự động.
2. **Xiaomi Official Global Recovery OTA (`https://update.intl.miui.com/updates/miotaV3.php` + HTTP `206 Partial Content`)** — tự dò bản ROM Global chính thức mới nhất của `songyuan_global` (hỗ trợ cả `LatestRom` và `CurrentRom`, tự tiến chuỗi nhảy đa chặng sang HyperOS mới hơn), đọc `AndroidManifest.xml` trực tiếp trong `payload.bin` (hỗ trợ ZIP64 + EROFS + LZ4 + tự dò lại thư mục ứng dụng nếu Xiaomi đổi tên) qua HTTP Range trên CDN `*.d.miui.com` mà không cần tải cả gói ROM 9 GB, chỉ trích đúng APK khi có bản mới hơn.

Mỗi ứng dụng được so sánh giữa cả 2 nguồn chính chủ, chọn bản Global có `versionCode` cao nhất, kiểm định đủ **5 lớp**:
1. Tồn tại tệp, giới hạn dung lượng (`100 KB`–`512 MB`), magic ZIP `PK\x03\x04` (và MD5 đối với nguồn Market).
2. `aapt2 dump badging`: đúng `packageName`, `versionCode > min_version_code`, khớp `version_marker` & chặn bản `-cn`/`_cn`, bắt buộc `minSdkVersion <= 37` (chặn bản xem trước không phải số), bắt buộc ABI `arm64-v8a` (đọc cả `native-code:` lẫn `alt-native-code:`).
3. `apksigner verify --print-certs` (fail-closed, chỉ đọc `stdout`, loại trừ Source Stamp): ghim cứng chứng chỉ ký số gốc Xiaomi cho cả 10/10 gói.
4. Tính toàn vẹn `SHA-256`.
5. Đặt tên tệp sạch chuẩn `manifest.json` (giữ hậu tố `_exp`, tránh trùng tên cũ, chống path traversal).

## 1. Cài đặt lên repo `tnyfishy/songyuan-cn-provision`

Sao chép đúng **2 tệp** sau vào thư mục gốc của repo (giữ nguyên đường dẫn tương đối):

1. `.github/workflows/sync-global-apps.yml`
2. `scripts/sync_global_apps.py`

*(Tùy chọn: chép thêm `scripts/test_sync_global_apps.py` để chạy bộ unit test cục bộ hoặc trên CI. Lưu ý đảm bảo quyền push nhánh mặc định cho `github-actions[bot]` nếu repo bật branch protection.)*

## 2. Chạy trên GitHub Actions

1. Mở repo `tnyfishy/songyuan-cn-provision` → tab **Actions** → **Sync Global System Apps**.
2. Bấm **Run workflow** với các tham số tùy chọn:
   - `dry_run`: `true` chỉ soi máy chủ Xiaomi (không tải APK / không sửa `manifest.json`), `false` để tải, đẩy Release và commit `manifest.json`.
   - `source`: `auto` (cả Market + Recovery OTA), `market` (chỉ Market), hoặc `ota` (chỉ Recovery OTA).
   - `packages`: để trống để đồng bộ đủ 10 gói, hoặc danh sách gói cách nhau bằng dấu phẩy (ví dụ `com.miui.gallery,com.hyper.gallery.plugin`).
   - `release_tag`: thẻ GitHub Release đích (mặc định `v1`).
3. Lịch tự động chạy vào **10:00 sáng Chủ nhật hằng tuần** (giờ Việt Nam, `0 3 * * 0` UTC), giới hạn thời gian `25` phút.
4. Tài sản APK cũ trên Release `v1` được giữ nguyên có chủ đích để máy khách đọc cache `jsDelivr` không bị lỗi `404` trong lúc bản manifest mới lan truyền.

## 3. Chạy cục bộ trên máy tính

Yêu cầu môi trường cục bộ (khi chạy thật không bật `--dry-run`): Python `3.10+`, Android `build-tools` (`aapt2` + `apksigner` trong `PATH` hoặc `ANDROID_HOME`), `java` (cho `apksigner`), và `gh` CLI đã đăng nhập (nếu dùng `--upload-release`).

```bash
# Chạy toàn bộ bộ unit test (Linux/macOS dùng python3, Windows dùng python)
python3 scripts/test_sync_global_apps.py

# Soi bản mới trực tiếp từ cả 2 máy chủ chính chủ Xiaomi (không tải / không sửa manifest)
python3 scripts/sync_global_apps.py --manifest manifest.json --dry-run

# Tải & kiểm định đủ 5 lớp cục bộ (không đẩy lên GitHub Release) cho 1 gói cụ thể
python3 scripts/sync_global_apps.py --manifest manifest.json --packages com.hyper.gallery.plugin

# Đẩy trực tiếp lên GitHub Release v1 và cập nhật manifest.json
python3 scripts/sync_global_apps.py --manifest manifest.json --upload-release --release-tag v1 --repo tnyfishy/songyuan-cn-provision

# Trích xuất ngoại tuyến từ gói ROM Recovery OTA chính chủ Xiaomi cục bộ
python3 scripts/sync_global_apps.py --manifest manifest.json --source ota --ota-zip path/to/songyuan_global-ota_full.zip --dry-run
```

Các cờ nâng cao: `--ota-seed-version <OS...>` (bản ROM khởi đầu để dò `miotaV3.php`), `--sdk-int <n>` & `--max-min-sdk <n>` (chuẩn bị cho Android 18+), `--work-dir <dir>` (thư mục tạm tùy chỉnh).

## 4. Lưu ý bảo trì `version_marker`

Ba gói trong `manifest.json` đang khóa chặt đầu số nhánh (`com.xiaomi.scanner: "13.2204."`, `com.xiaomi.aiasst.vision: "5.14.4."`, `com.android.providers.downloads.ui: "^26."`) để đồng bộ với lớp kiểm tra `CnProvisionPolicy.isGlobalBuild()` trên máy. Khi Xiaomi nâng sang nhánh mới (ví dụ `13.2205.x`, `5.15.x`, hoặc `27.x` năm 2027), công cụ sẽ báo rõ trạng thái **`SKIP`** kèm cảnh báo trong bảng tổng kết để cập nhật đồng bộ `version_marker` trong `manifest.json`.
