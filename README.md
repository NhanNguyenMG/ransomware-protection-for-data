# Ransomware Protection for Data: S3 Object Lock, Versioning, and Immutable Backups

Đồ án môn học **Cloud Computing** (HK1 2026–2027) — Nhóm chủ đề **Security & Compliance**.

## Thông tin chung

- **Giảng viên hướng dẫn:** Huỳnh Xuân Phụng
- **Thành viên nhóm:**
  - Sinh viên 1 — MSSV: `24110290`
  - Sinh viên 2 — MSSV: `24110301`
- **Môi trường triển khai:** AWS Academy Learner Lab
  - **Region:** `us-east-1` (US East — N. Virginia)
  - **IAM Role:** `LabRole`
  - **Resource Tags:** `Project=RansomwareProtection`, `Owner=24110290-24110301`

## Mục tiêu & Dịch vụ AWS sử dụng

Xây dựng kiến trúc bảo vệ dữ liệu nhiều lớp trước tấn công ransomware (mã hóa ghi đè, xóa mềm, cố xóa phiên bản cũ), kết hợp sao lưu tách biệt, giám sát cảnh báo và kiểm thử khôi phục dữ liệu:

- **Amazon VPC & S3 Gateway Endpoint:** Tách biệt hạ tầng mạng và định tuyến nội bộ tới S3.
- **Amazon S3 (Versioning, SSE-KMS, Bucket Policy / Object Lock):** Lưu trữ đa phiên bản, mã hóa phía máy chủ bằng CMK và chặn xóa trái phép.
- **AWS KMS:** Quản lý khóa mã hóa đối xứng riêng (Customer Managed Key).
- **AWS Backup:** Tạo bản sao lưu tách biệt để phục hồi dữ liệu khi kho chính gặp sự cố.
- **AWS CloudTrail, Amazon EventBridge, SNS & CloudWatch:** Ghi nhận sự kiện truy cập dữ liệu S3, phát hiện hành vi bất thường và gửi cảnh báo tự động.

## Cấu trúc thư mục

```text
ransomware-protection-for-data/
├── README.md                  # Tài liệu tổng quan đồ án và quy trình làm việc
├── .gitignore                 # Loại trừ file IDE (.idea/), file tạm và khóa bí mật
├── docs/
│   ├── architecture/          # Sơ đồ kiến trúc hệ thống (.drawio và ảnh .png)
│   └── reports/               # Báo cáo tiến độ và Worklog theo từng tuần
├── configs/
│   └── week1/                 # File cấu hình JSON xuất thực tế từ AWS CLI
├── policies/                  # File JSON cho S3 Bucket Policy và EventBridge Rules
├── scripts/                   # Script Python mô phỏng ransomware và khôi phục dữ liệu
├── sample_data/               # Bộ dữ liệu mẫu dùng cho kiểm thử
└── evidence/
    └── week1/                 # Ảnh chụp minh chứng AWS Console / CloudShell theo tuần
```

## Lộ trình thực hiện 4 tuần

| Tuần | Mốc nộp | Nội dung chính | Trạng thái |
| :--- | :---: | :--- | :---: |
| **Tuần 1** | 11/12 | Khởi tạo repo, nghiên cứu dịch vụ, vẽ sơ đồ kiến trúc, dựng nền tảng (VPC, KMS, S3, AWS Backup opt-in) và gắn tags | Đang thực hiện |
| **Tuần 2** | 18/12 | Cấu hình Bucket Policy (giả lập MFA-Delete), triển khai AWS Backup Vault, viết và chạy script mô phỏng tấn công & khôi phục | Chưa bắt đầu |
| **Tuần 3** | 25/12 | Tích hợp CloudTrail (S3 Data Events), EventBridge, SNS Email và CloudWatch Alarm giám sát bất thường | Chưa bắt đầu |
| **Tuần 4** | 01/01 | Kiểm thử tổng thể (đo MTTD, RTO, RPO), tối ưu chi phí, dọn dẹp tài nguyên, hoàn thiện báo cáo và video demo | Chưa bắt đầu |

## Quy trình làm việc với Git Branch

1. Nhánh `main` giữ bản ổn định dùng để nộp báo cáo.
2. Mỗi đầu việc tách nhánh riêng từ `main` (ví dụ: `week1/aws-foundation`, `week1/architecture-report`).
3. Sau khi hoàn thành và kiểm tra, tạo **Pull Request** để thành viên còn lại review và merge vào `main`.
