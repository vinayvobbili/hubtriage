# ---------------------------------------------- the hosted agent's evidence
#
# After each triage the function copies the case directory (finding, AWS's
# answers, the prompt the model saw, its answer, the hash-chained ledger) here,
# before the verdict is written back, so the hash in the finding's note can be
# checked and the triage replayed: `hubtriage fetch <finding id>`. See
# src/hubtriage/archive.py.
#
# Who can do what:
# - the function's own role: PutObject under cases/, new objects only. It cannot
#   read, list or delete, and the policy below refuses a write that could
#   replace an object (no If-None-Match header).
# - hubtriage-agent: nothing, by an explicit deny here. The agent's session has
#   read the finding's text and talks to the model; it must not be able to add,
#   change, read or remove the record of how a finding was judged.
#   `hubtriage check-iam` tries all four.
# - people: the account's administrators, through Identity Center, read it.
#
# No versioning or Object Lock. Overwrites are refused at the door, and no
# writer may delete, so versions would only keep copies of nothing. Object Lock
# would also stop an administrator removing a case written by mistake (a real
# address, a secret in a finding) before it expires, and in governance mode an
# administrator can lift it anyway. Expiry does the deleting.

locals {
  # Spelled out, as the queue's ARN is, so the policies and the function's
  # environment that name the bucket show in full in a plan.
  evidence_bucket     = "hubtriage-evidence-${local.security_account}"
  evidence_bucket_arn = "arn:aws:s3:::${local.evidence_bucket}"
}

resource "aws_s3_bucket" "evidence" {
  bucket = local.evidence_bucket
}

resource "aws_s3_bucket_public_access_block" "evidence" {
  bucket                  = aws_s3_bucket.evidence.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

# ACLs off: the bucket policy and IAM are the only way in.
resource "aws_s3_bucket_ownership_controls" "evidence" {
  bucket = aws_s3_bucket.evidence.id
  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

# SSE-S3, said out loud rather than left to the default. A customer managed KMS
# key would add a second gate (kms:Decrypt) and a CloudTrail line per read, for
# about a dollar a month; the deny on the agent below already does the gating.
# SSE-C is refused: a writer's own key would leave evidence no one here can read.
resource "aws_s3_bucket_server_side_encryption_configuration" "evidence" {
  bucket = aws_s3_bucket.evidence.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
    blocked_encryption_types = ["SSE-C"]
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "evidence" {
  bucket = aws_s3_bucket.evidence.id
  rule {
    id     = "expire"
    status = "Enabled"
    filter {}
    expiration {
      days = var.evidence_retention_days
    }
    abort_incomplete_multipart_upload {
      days_after_initiation = 1
    }
  }
}

data "aws_iam_policy_document" "evidence_bucket" {
  statement {
    sid       = "TlsOnly"
    effect    = "Deny"
    actions   = ["s3:*"]
    resources = [local.evidence_bucket_arn, "${local.evidence_bucket_arn}/*"]
    principals {
      type        = "*"
      identifiers = ["*"]
    }
    condition {
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["false"]
    }
  }

  # Evidence is added, never replaced: a PutObject (or a multipart upload's
  # completion) without If-None-Match is refused, so a write to a key that
  # exists fails with 412 instead of overwriting it. Also refuses CopyObject in.
  statement {
    sid       = "NewObjectsOnly"
    effect    = "Deny"
    actions   = ["s3:PutObject"]
    resources = ["${local.evidence_bucket_arn}/*"]
    principals {
      type        = "*"
      identifiers = ["*"]
    }
    condition {
      test     = "Bool"
      variable = "s3:ObjectCreationOperation"
      values   = ["true"]
    }
    condition {
      test     = "Null"
      variable = "s3:if-none-match"
      values   = ["true"]
    }
  }

  # Whatever the agent's own policy says now or later.
  statement {
    sid       = "NotTheAgent"
    effect    = "Deny"
    actions   = ["s3:*"]
    resources = [local.evidence_bucket_arn, "${local.evidence_bucket_arn}/*"]
    principals {
      type        = "*"
      identifiers = ["*"]
    }
    condition {
      test     = "ArnEquals"
      variable = "aws:PrincipalArn"
      values   = [aws_iam_role.agent.arn]
    }
  }
}

resource "aws_s3_bucket_policy" "evidence" {
  bucket = aws_s3_bucket.evidence.id
  policy = data.aws_iam_policy_document.evidence_bucket.json
  # A policy that names principal "*" is checked against the public access
  # block; let the block land first.
  depends_on = [aws_s3_bucket_public_access_block.evidence]
}
