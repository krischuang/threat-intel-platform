data "aws_iam_policy_document" "apprunner_assume_role" {
  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["tasks.apprunner.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "apprunner_instance" {
  name               = "threat-intel-apprunner-${var.environment_name}"
  assume_role_policy = data.aws_iam_policy_document.apprunner_assume_role.json
}

# Scoped to exactly the two tables (and their indexes) and the one KMS
# key this service needs — not a wildcard "dynamodb:*" on "*".
data "aws_iam_policy_document" "apprunner_data_access" {
  statement {
    effect = "Allow"
    actions = [
      "dynamodb:GetItem",
      "dynamodb:PutItem",
      "dynamodb:Query",
    ]
    resources = [
      aws_dynamodb_table.security_events.arn,
      "${aws_dynamodb_table.security_events.arn}/index/*",
      aws_dynamodb_table.incidents.arn,
      "${aws_dynamodb_table.incidents.arn}/index/*",
    ]
  }

  statement {
    effect    = "Allow"
    actions   = ["kms:Decrypt", "kms:GenerateDataKey"]
    resources = [aws_kms_key.data.arn]
  }
}

resource "aws_iam_role_policy" "apprunner_data_access" {
  name   = "data-access"
  role   = aws_iam_role.apprunner_instance.id
  policy = data.aws_iam_policy_document.apprunner_data_access.json
}

resource "aws_apprunner_service" "this" {
  service_name = "threat-intel-${var.environment_name}"

  source_configuration {
    auto_deployments_enabled = false

    image_repository {
      image_identifier      = var.container_image
      image_repository_type = "ECR_PUBLIC"

      image_configuration {
        port = "8000"
        runtime_environment_variables = {
          EVENTS_TABLE    = aws_dynamodb_table.security_events.name
          INCIDENTS_TABLE = aws_dynamodb_table.incidents.name
          AWS_REGION      = var.region
        }
      }
    }
  }

  instance_configuration {
    instance_role_arn = aws_iam_role.apprunner_instance.arn
    cpu               = "0.25 vCPU"
    memory            = "0.5 GB"
  }
}
