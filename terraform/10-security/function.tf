# ------------------------------------------------- the agent, hosted
#
# `hubtriage consume --write-back`, run by Lambda from the findings queue, so
# triage no longer waits for a laptop to be awake. The package is built by
# `python scripts/build_lambda.py build` before a plan; the code is in
# src/hubtriage/lambda_handler.py.
#
# The function's own role can do four things: take messages off the queue (the
# event source mapping polls with it), write this function's logs, assume
# hubtriage-agent, and add each triage's case to the evidence bucket
# (evidence.tf). Every triage runs as hubtriage-agent, so the function can do
# no more than the agent can, its denies included, and hubtriage-enrich in the
# member accounts keeps trusting exactly one principal.
#
# Off switch: `triage_function_enabled = false` disables the trigger; messages
# then wait on the queue as they did before, for `hubtriage consume`.

locals {
  function_name = "hubtriage-triage"
  # Six times the function's timeout is AWS's guidance for a queue that feeds a
  # function, so a batch retried after throttling does not reappear mid-run.
  # The finding's import can take minutes to show in GetFindings (hub.READ_ATTEMPTS),
  # and the model gets its own HUBTRIAGE_BEDROCK_TIMEOUT inside this.
  function_timeout = 300
  # The id the function asks Bedrock for: the last part of the one ARN it may invoke.
  triage_model = length(var.bedrock_model_arns) > 0 ? regex("[^/]+$", var.bedrock_model_arns[0]) : ""
}

data "aws_iam_policy_document" "function_trust" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
  }
}

data "aws_iam_policy_document" "function" {
  statement {
    sid = "ConsumeTheQueue"
    actions = [
      "sqs:ChangeMessageVisibility",
      "sqs:DeleteMessage",
      "sqs:GetQueueAttributes",
      "sqs:ReceiveMessage",
    ]
    resources = [local.findings_queue_arn]
  }

  # Into the group Terraform made, with its retention. No logs:CreateLogGroup, so
  # the function cannot make one that keeps logs forever.
  statement {
    sid       = "OwnLogs"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.function.arn}:*"]
  }

  statement {
    sid       = "BecomeTheAgent"
    actions   = ["sts:AssumeRole"]
    resources = [aws_iam_role.agent.arn]
  }

  # With the function's own credentials, not the agent's (evidence.tf). Write
  # only: no Get, List or Delete, and the bucket policy refuses an overwrite.
  statement {
    sid       = "KeepEvidence"
    actions   = ["s3:PutObject"]
    resources = ["${local.evidence_bucket_arn}/cases/*"]
  }
}

resource "aws_iam_role" "function" {
  name               = "hubtriage-triage-function"
  description        = "hubtriage Lambda: consume the findings queue, write its logs, assume hubtriage-agent"
  assume_role_policy = data.aws_iam_policy_document.function_trust.json
}

resource "aws_iam_role_policy" "function" {
  name   = "hubtriage-triage-function"
  role   = aws_iam_role.function.id
  policy = data.aws_iam_policy_document.function.json
}

resource "aws_cloudwatch_log_group" "function" {
  name              = "/aws/lambda/${local.function_name}"
  retention_in_days = var.function_log_retention_days
}

resource "aws_lambda_function" "triage" {
  function_name    = local.function_name
  description      = "hubtriage: triage findings from the queue, as hubtriage-agent, with Bedrock"
  role             = aws_iam_role.function.arn
  runtime          = "python3.13" # with scripts/build_lambda.py's PYTHON and PLATFORM
  architectures    = ["arm64"]
  handler          = "hubtriage.lambda_handler.handler"
  filename         = var.function_package
  source_code_hash = filebase64sha256(var.function_package)
  memory_size      = 512
  timeout          = local.function_timeout

  # Only Bedrock: no public model API, no key, nothing secret in the environment.
  # HUBTRIAGE_MAY_DISMISS stays unset, so a benign verdict from this model goes to a person.
  environment {
    variables = {
      HUBTRIAGE_LLM             = "bedrock"
      HUBTRIAGE_BEDROCK_MODEL   = local.triage_model
      HUBTRIAGE_BEDROCK_TIMEOUT = "120"
      HUBTRIAGE_AGENT_ROLE_ARN  = aws_iam_role.agent.arn
      HUBTRIAGE_ENRICH_ROLE     = "hubtriage-enrich"
      HUBTRIAGE_PRODUCT         = "GuardDuty"
      HUBTRIAGE_EVIDENCE_BUCKET = local.evidence_bucket
    }
  }

  logging_config {
    log_format = "Text" # each verdict is already one JSON line, which Logs Insights reads
    log_group  = aws_cloudwatch_log_group.function.name
  }

  # The bucket's policy first, so no case is written before the agent is shut out.
  depends_on = [aws_iam_role_policy.function, aws_s3_bucket_policy.evidence]

  lifecycle {
    precondition {
      condition     = local.triage_model != ""
      error_message = "The function needs a model: set bedrock_model_arns in terraform.tfvars."
    }
  }
}

# One message per invocation, so a timeout or a stop costs one message, and at
# most two at once (the lowest Lambda allows): this account's concurrency quota
# is too small to reserve any, and two keeps Bedrock spend and throttling bounded.
resource "aws_lambda_event_source_mapping" "findings" {
  event_source_arn        = aws_sqs_queue.findings.arn
  function_name           = aws_lambda_function.triage.arn
  enabled                 = var.triage_function_enabled
  batch_size              = 1
  function_response_types = ["ReportBatchItemFailures"]
  scaling_config {
    maximum_concurrency = 2
  }
}

# A failed invocation means something that is not about one finding: no model
# answered, AWS was unreachable, or the agent's role was refused. The messages
# go back on the queue; this says so before they reach the dead-letter queue.
resource "aws_cloudwatch_metric_alarm" "function_errors" {
  alarm_name          = "hubtriage-function-errors"
  alarm_description   = "The triage function failed; its messages are back on the queue."
  namespace           = "AWS/Lambda"
  metric_name         = "Errors"
  dimensions          = { FunctionName = aws_lambda_function.triage.function_name }
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  comparison_operator = "GreaterThanThreshold"
  threshold           = 0
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.alerts.arn]
}
