from __future__ import annotations

import argparse
import hashlib
import json
import sys
import time
from datetime import datetime, timezone

import boto3
from botocore.exceptions import ClientError

DEFAULT_REGION = "us-east-1"


def compute_sha256(data: bytes) -> str:
    """Compute the hexadecimal SHA-256 digest of a byte sequence."""
    return hashlib.sha256(data).hexdigest()


def verify_objects(s3_client, bucket: str, baseline_files: list[dict], key_prefix_override: str | None = None) -> list[dict]:
    """Download latest objects and compare SHA-256 hashes against the pre-attack baseline."""
    results = []
    for entry in baseline_files:
        original_key = entry["key"]
        if key_prefix_override is not None:
            filename = original_key.rsplit("/", 1)[-1]
            target_key = f"{key_prefix_override.rstrip('/')}/{filename}" if key_prefix_override else filename
        else:
            target_key = original_key

        try:
            resp = s3_client.get_object(Bucket=bucket, Key=target_key)
            body = resp["Body"].read()
            actual_sha256 = compute_sha256(body)
            expected_sha256 = entry["sha256"]
            matched = actual_sha256 == expected_sha256
            results.append({
                "key": target_key,
                "expected_sha256": expected_sha256,
                "actual_sha256": actual_sha256,
                "size_bytes": len(body),
                "restored_version_id": resp.get("VersionId"),
                "integrity_match": matched,
            })
            status = "MATCH" if matched else "MISMATCH"
            print(f"  - [{status}] {target_key}")
            print(f"      Expected SHA-256 : {expected_sha256}")
            print(f"      Actual   SHA-256 : {actual_sha256}")
        except ClientError as exc:
            err = f"{exc.response['Error']['Code']}: {exc.response['Error']['Message']}"
            results.append({
                "key": target_key,
                "expected_sha256": entry["sha256"],
                "actual_sha256": None,
                "integrity_match": False,
                "error": err,
            })
            print(f"  - [ERROR] {target_key} -> {err}")
    return results


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Recover S3 objects from clean VersionIds and verify SHA-256 integrity."
    )
    parser.add_argument("--manifest", default="baseline_manifest.json", help="Path to pre-attack baseline JSON")
    parser.add_argument("--bucket", default=None, help="Override target S3 bucket (useful with --verify-only)")
    parser.add_argument("--prefix", default=None, help="Override key prefix (useful with --verify-only)")
    parser.add_argument("--region", default=DEFAULT_REGION, help="AWS region")
    parser.add_argument("--report", default="recovery_s3_report.json", help="Output path for recovery report JSON")
    parser.add_argument("--verify-only", action="store_true", help="Only verify SHA-256 checksums without restoring")
    args = parser.parse_args()

    try:
        with open(args.manifest, "r", encoding="utf-8") as f:
            manifest = json.load(f)
    except FileNotFoundError:
        print(f"[ERROR] Baseline manifest '{args.manifest}' not found. Run simulate_ransomware.py first.")
        sys.exit(1)

    bucket = args.bucket or manifest["bucket"]
    prefix = args.prefix if args.prefix is not None else manifest["prefix"]
    baseline_files = manifest["files"]
    s3 = boto3.client("s3", region_name=args.region)

    if args.verify_only:
        print("=" * 70)
        print("SHA-256 INTEGRITY VERIFICATION (VERIFY-ONLY MODE)")
        print(f"Target Bucket : {bucket}")
        print(f"Target Prefix : {prefix}")
        print(f"Timestamp UTC : {datetime.now(timezone.utc).isoformat()}")
        print("=" * 70)
        print("\n[Verification] Comparing objects against pre-attack baseline...")
        verification_results = verify_objects(
            s3,
            bucket=bucket,
            baseline_files=baseline_files,
            key_prefix_override=args.prefix,
        )
        all_passed = all(item["integrity_match"] for item in verification_results)
        print("\n" + "=" * 70)
        print(f"VERIFICATION RESULT : {'ALL FILES MATCH 100%' if all_passed else 'INTEGRITY CHECK FAILED'}")
        print("=" * 70)
        sys.exit(0 if all_passed else 1)

    # Full S3 Versioning recovery mode
    recovery_started_utc = datetime.now(timezone.utc).isoformat()
    print("=" * 70)
    print("S3 VERSIONING RECOVERY")
    print(f"Target Bucket : {bucket}")
    print(f"Target Prefix : {prefix}")
    print(f"Started UTC   : {recovery_started_utc}")
    print("=" * 70)

    print("\n[Step 1] Restoring clean versions via copy_object (preserves immutable history)...")
    timer_start = time.perf_counter()

    restored_actions = []
    for entry in baseline_files:
        key = entry["key"]
        clean_vid = entry["clean_version_id"]
        copy_resp = s3.copy_object(
            Bucket=bucket,
            Key=key,
            CopySource={"Bucket": bucket, "Key": key, "VersionId": clean_vid},
        )
        new_vid = copy_resp["VersionId"]
        restored_actions.append({
            "key": key,
            "source_clean_version_id": clean_vid,
            "restored_latest_version_id": new_vid,
        })
        print(f"  - [RESTORED] {key} (from clean VersionId {clean_vid} -> new latest {new_vid})")

    # Soft-delete the ransom note so it no longer appears in production listing
    ransom_note_key = f"{prefix.rstrip('/')}/README_RANSOM.txt"
    s3.delete_object(Bucket=bucket, Key=ransom_note_key)
    print(f"  - [CLEANED]  Removed active ransom note '{ransom_note_key}' (soft-delete)")

    rto_seconds = round(time.perf_counter() - timer_start, 3)
    recovery_completed_utc = datetime.now(timezone.utc).isoformat()
    print(f"\n[Timing] S3 Versioning Recovery RTO = {rto_seconds} seconds")

    print("\n[Step 2] Verifying post-recovery SHA-256 integrity...")
    verification_results = verify_objects(s3, bucket=bucket, baseline_files=baseline_files)
    all_passed = all(item["integrity_match"] for item in verification_results)

    report_data = {
        "method": "S3 Versioning (copy_object from clean VersionId)",
        "bucket": bucket,
        "prefix": prefix,
        "recovery_started_utc": recovery_started_utc,
        "recovery_completed_utc": recovery_completed_utc,
        "rto_seconds": rto_seconds,
        "rpo": "0 seconds (near-zero for all versioned objects uploaded before attack)",
        "files_restored": len(restored_actions),
        "all_checksums_matched": all_passed,
        "restored_actions": restored_actions,
        "integrity_verification": verification_results,
    }
    with open(args.report, "w", encoding="utf-8") as f:
        json.dump(report_data, f, indent=2)

    print("\n" + "=" * 70)
    print("RECOVERY SUMMARY")
    print(f"Files restored       : {len(restored_actions)}")
    print(f"Measured RTO         : {rto_seconds} seconds")
    print(f"Measured RPO         : 0 (all pre-attack object versions preserved)")
    print(f"Integrity (SHA-256)  : {'PASS - 100% MATCH' if all_passed else 'FAIL'}")
    print(f"Report saved to      : {args.report}")
    print("=" * 70)
    sys.exit(0 if all_passed else 1)


if __name__ == "__main__":
    main()
