# BÁO CÁO TIẾN ĐỘ TUẦN 2

**Đề tài:** Ransomware Protection for Data: S3 Object Lock, Versioning, and Immutable Backups (Group: Security & Compliance)

**Thành viên:** Nguyễn Hiếu Kỳ Nhân (24110290), Hồ Công Phong (24110301)

**GitHub Repository:** https://github.com/NhanNguyenMG/ransomware-protection-for-data

**Sơ đồ kiến trúc (cập nhật Tuần 2):** https://github.com/NhanNguyenMG/ransomware-protection-for-data/blob/main/docs/architecture/Ransomware_Protection_Architecture.png

**Thư mục bằng chứng Tuần 2:** https://github.com/NhanNguyenMG/ransomware-protection-for-data/tree/main/evidence/week-2

## 1. Mục tiêu Tuần 2

Theo nhận xét báo cáo Tuần 1, Thầy đồng ý cách nhóm xử lý giới hạn S3 Object Lock trên Learner Lab: ghi nhận ràng buộc và dùng S3 Versioning + AWS Backup. Tuần 2 nhóm thực hiện:

- Mô phỏng ransomware (mã hóa ghi đè, xóa mềm) trên dữ liệu mẫu.
- Khôi phục từ VersionId sạch và từ AWS Backup, đối chiếu checksum SHA-256.
- Đo RTO/RPO của hai phương án.

## 2. Nội dung đã thực hiện

Cả hai thành viên triển khai trên Learner Lab riêng, region us-east-1, dùng LabRole.

| Hạng mục | Nhân (412337355379) | Phong (211125368622) |
| :--- | :--- | :--- |
| Bucket chính | ransomware-lab-data-24110290-2026 | ransomware-lab-data-24110301-2026 |
| Bucket khôi phục | ransomware-lab-restore-24110290-2026 | ransomware-lab-restore-24110301-2026 |
| S3 Gateway Endpoint | vpce-08052b02177499b99 | vpce-07586ba64afac1ae6 |
| Backup Vault | ransomware-backup-vault | ransomware-backup-vault |
| Backup Plan | ransomware-s3-backup-plan | daily-s3-backup-rule |

### 2.1. Gắn route table vào S3 Gateway Endpoint

Gắn ransomware-lab-rtb-public vào S3 Gateway Endpoint. Route tới prefix list pl-63a5400a qua endpoint ở trạng thái Active, lưu lượng từ subnet tới S3 không đi qua Internet Gateway.

### 2.2. Bucket Policy giả lập MFA-Delete

Áp dụng Bucket Policy từ chối s3:DeleteObjectVersion và s3:PutBucketVersioning khi request không có MFA.

- Tắt (Suspend) Versioning trên Console: bị từ chối (You don't have permissions to edit Bucket Versioning).
- Xóa vĩnh viễn VersionId sạch: AccessDenied, explicit deny in a resource-based policy.

Đây là biện pháp thay thế, không tương đương S3 Object Lock hay MFA Delete thật: người có quyền sửa hoặc xóa Bucket Policy vẫn có thể gỡ chốt chặn này.

File policy (bản dùng cho bucket của Nhân): https://github.com/NhanNguyenMG/ransomware-protection-for-data/blob/main/policies/s3_bucket_policy_deny_delete_version.json

### 2.3. AWS Backup

- Tạo Backup Vault ransomware-backup-vault (không bật Vault Lock). Trên tài khoản Nhân, vault được mã hóa bằng KMS CMK ransomware-lab-s3-key.
- Chạy On-demand Backup cho bucket S3 đến trạng thái Completed trước khi mô phỏng tấn công.
- Tạo Backup Plan hằng ngày, lưu 7 ngày, gán đúng bucket chính bằng LabRole.

### 2.4. Mô phỏng ransomware

Script simulate_ransomware.py chạy trên CloudShell, chỉ tác động prefix production/:

1. Ghi lại baseline (VersionId, SHA-256) của 3 file.
2. Ghi đè contract_01.txt và customer_records.csv bằng dữ liệu đã xáo trộn (XOR + Base64, đảo ngược được, chỉ dùng mô phỏng).
3. Xóa mềm financial_q4.txt (tạo Delete Marker).
4. Thử xóa vĩnh viễn một VersionId sạch: bị chặn.
5. Tạo file README_RANSOM.txt giả lập.

### 2.5. Khôi phục và kiểm tra toàn vẹn

- **S3 Versioning:** recover_s3.py dùng copy_object chép VersionId sạch thành phiên bản mới nhất, xóa mềm ransom note và so SHA-256. Lịch sử phiên bản được giữ nguyên.
- **AWS Backup:** khôi phục toàn bộ bucket (Latest version only) từ Recovery Point sang bucket tạm có bật Versioning, bỏ khôi phục ACL, sau đó chạy recover_s3.py --verify-only.

Script: https://github.com/NhanNguyenMG/ransomware-protection-for-data/blob/main/scripts/simulate_ransomware.py và https://github.com/NhanNguyenMG/ransomware-protection-for-data/blob/main/scripts/recover_s3.py

## 3. Kết quả đo RTO/RPO (ngày 15/12/2026, giờ UTC+07:00)

| Chỉ số | Nhân: S3 Versioning | Nhân: AWS Backup | Phong: S3 Versioning | Phong: AWS Backup |
| :--- | :--- | :--- | :--- | :--- |
| Thời điểm tấn công | 15:25:06 | 15:25:06 | 21:22:26 | 21:22:26 |
| Bắt đầu khôi phục | 15:31:10 | 15:44:32 | 21:24:48 | 21:35:05 |
| Hoàn tất khôi phục | 15:31:10 | 15:48:48 | 21:24:49 | 21:39:20 |
| RTO đo được | 0,34 giây | 255,5 giây | 0,338 giây | khoảng 255 giây |
| SHA-256 | 3/3 khớp | 3/3 khớp | 3/3 khớp | 3/3 khớp |

| RPO | S3 Versioning | AWS Backup |
| :--- | :--- | :--- |
| Theo cơ chế | Gần 0 với object đã có phiên bản trước tấn công | Phụ thuộc lịch backup, khoảng 24 giờ với lịch hằng ngày (có thể dài hơn do start window) |
| Khoảng cách trong thử nghiệm, Nhân | 0 | Khoảng 74 phút (backup 14:11, tấn công 15:25) |
| Khoảng cách trong thử nghiệm, Phong | 0 | Khoảng 35 phút (backup 20:47, tấn công 21:22) |

**Phạm vi phép đo:**

- RTO chỉ tính thời gian chạy thao tác khôi phục, chưa gồm thời gian phát hiện và ra quyết định.
- RTO của AWS Backup tính đến khi dữ liệu có ở bucket tạm, chưa gồm việc chuyển về bucket chính.
- RPO của S3 Versioning suy ra từ việc các phiên bản sạch còn nguyên, không phải số đo thời gian.
- Dữ liệu mẫu rất nhỏ (3 file, dưới 2 KB), mỗi phương án đo một lần trên mỗi tài khoản, nên chưa suy rộng cho dữ liệu lớn.

**Nhận xét:** S3 Versioning khôi phục nhanh hơn nhiều, phù hợp khi bucket và lịch sử phiên bản còn nguyên. AWS Backup chậm hơn nhưng giữ một bản sao tách khỏi bucket, dùng khi bucket chính không còn tin cậy. Nên dùng kết hợp cả hai.

### 3.1. SHA-256 của dữ liệu gốc

Hai tài khoản có kích thước và mã băm khác nhau, nên mỗi tài khoản được đối chiếu với baseline riêng.

| File | Nhân | Phong |
| :--- | :--- | :--- |
| contract_01.txt | bdb6ee8451b8c1f62d374059c291529269cd6ff10fa3a0b89d03a5f170ad1a03 (603 B) | a47328df80c1585216717e86ef401e4cb33a3faac59b8eac5903b9615439b4f7 (619 B) |
| customer_records.csv | b9d2f0624bf69373e70fcc008fd4679d5e5fa735e879259ad59a68959ba8ac89 (394 B) | 92f93be854bd239855a73ee6e9987a7be242897c47bf9041f81662928d187aa2 (400 B) |
| financial_q4.txt | d663e5a6a63be5d9fa6966f49e4c4ad4570efaeea6aeed1cf0747fcd00641554 (599 B) | 79432db2c937bf33ae622bcf1c829366071048b5bcac9d20c471840f703e8a08 (616 B) |

## 4. Bằng chứng và commit

- Ảnh của Nhân (10 ảnh): https://github.com/NhanNguyenMG/ransomware-protection-for-data/tree/main/evidence/week-2/Nguy%E1%BB%85n_Hi%E1%BA%BFu_K%E1%BB%B3_Nh%C3%A2n_24110290
- Ảnh của Phong (10 ảnh): https://github.com/NhanNguyenMG/ransomware-protection-for-data/tree/main/evidence/week-2/H%C3%B4%CC%80_C%C3%B4ng_Phong_24110301
- Cấu hình và báo cáo JSON (tài khoản Nhân): https://github.com/NhanNguyenMG/ransomware-protection-for-data/tree/main/configs/week2
- Bucket Policy và script: https://github.com/NhanNguyenMG/ransomware-protection-for-data/commit/136f6803434b1121c478f1a0222fa2901aa72281
- Cấu hình CLI và báo cáo mô phỏng/khôi phục: https://github.com/NhanNguyenMG/ransomware-protection-for-data/commit/950db6071e91b7d57a822d49f2e8d5f20b8688d0
- Ảnh minh chứng của Nhân: https://github.com/NhanNguyenMG/ransomware-protection-for-data/commit/1aaceae62074f73fa4628744feb7070063e5fa97
- Cập nhật sơ đồ kiến trúc: https://github.com/NhanNguyenMG/ransomware-protection-for-data/commit/e2830135906467c868169622e26df407c3bbe330
- Ảnh minh chứng của Phong: https://github.com/NhanNguyenMG/ransomware-protection-for-data/commit/9bab3034a3a8a531ed81e04bb7f89e65a2df5502
- Merge nhánh week2/protection-backup-sim vào main: https://github.com/NhanNguyenMG/ransomware-protection-for-data/commit/aef604c1786cba0f115c2507990e72fa013546d9

## 5. Phân công và Worklog Tuần 2

| Thành viên | MSSV | Công việc đã thực hiện | Số giờ |
| :--- | :--- | :--- | :--- |
| Nguyễn Hiếu Kỳ Nhân | 24110290 | Viết Bucket Policy và 2 script; triển khai, mô phỏng, khôi phục trên tài khoản chính; xuất cấu hình JSON; chụp 10 ảnh; cập nhật sơ đồ kiến trúc | 8 giờ |
| Hồ Công Phong | 24110301 | Triển khai lại toàn bộ Tuần 2 trên Learner Lab riêng (endpoint, policy, backup, mô phỏng, hai cách khôi phục, đối chiếu SHA-256); chụp và đẩy 10 ảnh | 8 giờ |

## 6. Kế hoạch Tuần 3 (19/12 – 25/12)

- Bật CloudTrail S3 Data Events cho bucket chính.
- Tạo EventBridge Rule bắt các sự kiện xóa object và thay đổi cấu hình bucket, gửi cảnh báo qua SNS Email.
- Tạo CloudWatch Alarm phát hiện số lượng ghi đè/xóa bất thường.
- Kiểm thử cảnh báo bằng script mô phỏng và đo thời gian phát hiện (MTTD).