from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import sys
from datetime import datetime, timezone

import boto3
from botocore.exceptions import ClientError

DEFAULT_BUCKET = "ransomware-lab-data-24110290-2026"
DEFAULT_PREFIX = "production/"
DEFAULT_REGION = "us-east-1"
RANSOM_MARKER = b"[SIMULATED-RANSOMWARE-ENCRYPTED]\n"
DEMO_XOR_KEY = b"RANSOMWARE_LAB_DEMO_KEY_2026"


def compute_sha256(data: bytes) -> str:
    """Compute the hexadecimal SHA-256 digest of a byte sequence."""
    return hashlib.sha256(data).hexdigest()


def simulate_encrypt(data: bytes, key: bytes) -> bytes:
    """Reversibly scramble bytes using XOR + Base64 for safe academic demonstration."""
    xored = bytes(b ^ key[i % len(key)] for i, b in enumerate(data))
    encoded = base64.b64encode(xored)
    return RANSOM_MARKER + encoded


def list_target_keys(s3_client, bucket: str, prefix: str) -> list[str]:
    """List non-empty object keys under the given prefix, skipping folder markers and ransom note."""
    keys = []
    paginator = s3_client.get_paginator("list_objects_v2")
    for page in paginator.paginate(Bucket=bucket, Prefix=prefix):
        for obj in page.get("Contents", []):
            key = obj["Key"]
            if key.endswith("/") or key.endswith("README_RANSOM.txt"):
                continue
            keys.append(key)
    return sorted(keys)


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Safely simulate a ransomware attack on a versioned S3 prefix."
    )
    parser.add_argument("--bucket", default=DEFAULT_BUCKET, help="Target S3 bucket name")
    parser.add_argument("--prefix", default=DEFAULT_PREFIX, help="Target S3 prefix (must be non-empty)")
    parser.add_argument("--region", default=DEFAULT_REGION, help="AWS region")
    parser.add_argument("--manifest", default="baseline_manifest.json", help="Output path for baseline JSON")
    parser.add_argument("--report", default="attack_report.json", help="Output path for attack summary JSON")
    args = parser.parse_args()

    if not args.prefix or args.prefix == "/":
        print("[ERROR] Refusing to run on empty or root prefix for safety.")
        sys.exit(1)

    s3 = boto3.client("s3", region_name=args.region)
    attack_started_utc = datetime.now(timezone.utc).isoformat()

    print("=" * 70)
    print("RANSOMWARE SIMULATION (ACADEMIC LAB - SAFE MODE)")
    print(f"Target Bucket : {args.bucket}")
    print(f"Target Prefix : {args.prefix}")
    print(f"Timestamp UTC : {attack_started_utc}")
    print("=" * 70)

    # Phase 1: Capture clean pre-attack baseline (SHA-256 + clean VersionId)
    print("\n[Phase 1] Recording pre-attack clean baseline...")
    keys = list_target_keys(s3, args.bucket, args.prefix)
    if not keys:
        print(f"[ERROR] No target files found under s3://{args.bucket}/{args.prefix}")
        sys.exit(1)

    baseline_files = []
    raw_contents = {}
    for key in keys:
        response = s3.get_object(Bucket=args.bucket, Key=key)
        body = response["Body"].read()

        # Safety check: abort if data is already encrypted from a previous unrecovered run
        if body.startswith(RANSOM_MARKER):
            print(f"[ABORT] '{key}' is already encrypted! Run recover_s3.py before simulating again.")
            sys.exit(1)

        sha256_hash = compute_sha256(body)
        version_id = response["VersionId"]
        raw_contents[key] = body
        baseline_files.append({
            "key": key,
            "clean_version_id": version_id,
            "size_bytes": len(body),
            "sha256": sha256_hash,
            "last_modified": response["LastModified"].isoformat(),
        })
        print(f"  - {key} | Size: {len(body)} B | VersionId: {version_id} | SHA256: {sha256_hash[:16]}...")

    manifest_data = {
        "bucket": args.bucket,
        "prefix": args.prefix,
        "region": args.region,
        "captured_at_utc": attack_started_utc,
        "files": baseline_files,
    }
    with open(args.manifest, "w", encoding="utf-8") as f:
        json.dump(manifest_data, f, indent=2)
    print(f"  Saved clean baseline to '{os.path.abspath(args.manifest)}'")

    # Phase 2: Simulate encryption (overwrite all files except the last one if >= 2 files exist)
    print("\n[Phase 2] Simulating ransomware encryption (overwriting objects)...")
    encrypt_targets = keys[:-1] if len(keys) >= 2 else keys
    encrypted_results = []
    for key in encrypt_targets:
        ciphertext = simulate_encrypt(raw_contents[key], DEMO_XOR_KEY)
        put_resp = s3.put_object(
            Bucket=args.bucket,
            Key=key,
            Body=ciphertext,
            ContentType="text/plain",
        )
        new_vid = put_resp["VersionId"]
        encrypted_results.append({"key": key, "encrypted_version_id": new_vid})
        print(f"  - [ENCRYPTED] {key} -> New VersionId: {new_vid}")

    # Phase 3: Simulate soft deletion (creates a DeleteMarker on the last file)
    deleted_results = []
    if len(keys) >= 2:
        soft_delete_key = keys[-1]
        print(f"\n[Phase 3] Simulating soft deletion (DeleteMarker) on '{soft_delete_key}'...")
        del_resp = s3.delete_object(Bucket=args.bucket, Key=soft_delete_key)
        marker_vid = del_resp.get("VersionId")
        deleted_results.append({
            "key": soft_delete_key,
            "delete_marker": del_resp.get("DeleteMarker", False),
            "delete_marker_version_id": marker_vid,
        })
        print(f"  - [SOFT DELETED] {soft_delete_key} -> DeleteMarker: {del_resp.get('DeleteMarker')} (VersionId: {marker_vid})")

    # Phase 4: Attempt permanent deletion of an original clean VersionId (must be BLOCKED)
    print("\n[Phase 4] Attempting permanent deletion of clean VersionId (testing Bucket Policy)...")
    victim = baseline_files[0]
    permanent_delete_blocked = False
    permanent_delete_error = ""
    try:
        s3.delete_object(
            Bucket=args.bucket,
            Key=victim["key"],
            VersionId=victim["clean_version_id"],
        )
        print(f"  - [WARNING] Permanent delete SUCCEEDED unexpectedly for {victim['key']}!")
    except ClientError as exc:
        error_code = exc.response["Error"]["Code"]
        error_msg = exc.response["Error"]["Message"]
        permanent_delete_error = f"{error_code}: {error_msg}"
        if error_code == "AccessDenied":
            permanent_delete_blocked = True
            print(f"  - [BLOCKED BY BUCKET POLICY] Attempt to delete {victim['key']} (VersionId: {victim['clean_version_id']})")
            print(f"    AWS Response -> {permanent_delete_error}")
        else:
            print(f"  - [UNEXPECTED ERROR] {permanent_delete_error}")

    # Phase 5: Drop harmless academic ransom note
    ransom_note_key = f"{args.prefix.rstrip('/')}/README_RANSOM.txt"
    print(f"\n[Phase 5] Dropping simulated ransom note at '{ransom_note_key}'...")
    note_body = (
        "=== SIMULATED RANSOMWARE LAB NOTICE ===\n"
        "This is a harmless academic simulation for HCMUTE Cloud Computing Lab.\n"
        f"Simulated attack timestamp (UTC): {attack_started_utc}\n"
        "Original clean file versions remain protected by S3 Versioning and Bucket Policy.\n"
    ).encode("utf-8")
    note_resp = s3.put_object(
        Bucket=args.bucket,
        Key=ransom_note_key,
        Body=note_body,
        ContentType="text/plain",
    )
    print(f"  - [DROPPED] {ransom_note_key} (VersionId: {note_resp['VersionId']})")

    # Save structured attack report
    attack_report = {
        "bucket": args.bucket,
        "prefix": args.prefix,
        "attack_started_utc": attack_started_utc,
        "attack_completed_utc": datetime.now(timezone.utc).isoformat(),
        "encrypted_files": encrypted_results,
        "soft_deleted_files": deleted_results,
        "permanent_delete_test": {
            "target_key": victim["key"],
            "target_version_id": victim["clean_version_id"],
            "blocked_by_policy": permanent_delete_blocked,
            "aws_response": permanent_delete_error,
        },
        "ransom_note_key": ransom_note_key,
    }
    with open(args.report, "w", encoding="utf-8") as f:
        json.dump(attack_report, f, indent=2)

    print("\n" + "=" * 70)
    print("SIMULATION COMPLETE")
    print(f"Encrypted files      : {len(encrypted_results)}")
    print(f"Soft-deleted files   : {len(deleted_results)}")
    print(f"Clean version delete : {'BLOCKED (AccessDenied)' if permanent_delete_blocked else 'NOT BLOCKED'}")
    print(f"Attack report saved  : {args.report}")
    print("=" * 70)


if __name__ == "__main__":
    main()
