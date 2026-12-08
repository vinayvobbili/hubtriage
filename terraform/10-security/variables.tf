variable "region" {
  type    = string
  default = "us-east-1"
}

variable "alert_email" {
  description = "Where findings that need a person, and parked messages, are emailed."
  type        = string
}

variable "trail_retention_days" {
  description = "How long organization trail logs are kept."
  type        = number
  default     = 90
}

variable "bedrock_model_arns" {
  description = "Bedrock model (and inference profile) ARNs the agent may invoke. Empty: none. The triage function uses the first."
  type        = list(string)
  default     = []
}

variable "triage_function_enabled" {
  description = "The triage function's trigger. false: findings wait on the queue for `hubtriage consume`."
  type        = bool
  default     = true
}

variable "function_package" {
  description = "The zip `python scripts/build_lambda.py build` writes."
  type        = string
  default     = "../../build/lambda/hubtriage-triage.zip"
}

variable "evidence_retention_days" {
  description = "How long the hosted agent's case directories (evidence.tf) are kept before S3 expires them."
  type        = number
  default     = 90
}

variable "function_log_retention_days" {
  description = "How long the triage function's logs, one line per verdict, are kept."
  type        = number
  default     = 90
}
