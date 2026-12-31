resource "aws_kms_key" "data" {
  description             = "Encrypts the security_events and incidents DynamoDB tables"
  deletion_window_in_days = 7
  enable_key_rotation     = true
}

resource "aws_dynamodb_table" "security_events" {
  name         = "security_events-${var.environment_name}"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "id"

  attribute {
    name = "id"
    type = "S"
  }
  attribute {
    name = "sourceIp"
    type = "S"
  }
  attribute {
    name = "occurredAt"
    type = "S"
  }

  global_secondary_index {
    name            = "sourceIpIndex"
    hash_key        = "sourceIp"
    range_key       = "occurredAt"
    projection_type = "ALL"
  }

  server_side_encryption {
    enabled     = true
    kms_key_arn = aws_kms_key.data.arn
  }

  point_in_time_recovery {
    enabled = true
  }
}

resource "aws_dynamodb_table" "incidents" {
  name         = "incidents-${var.environment_name}"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "id"

  attribute {
    name = "id"
    type = "S"
  }
  attribute {
    name = "partition"
    type = "S"
  }
  attribute {
    name = "createdAt"
    type = "S"
  }

  global_secondary_index {
    name            = "createdAtIndex"
    hash_key        = "partition"
    range_key       = "createdAt"
    projection_type = "ALL"
  }

  server_side_encryption {
    enabled     = true
    kms_key_arn = aws_kms_key.data.arn
  }

  point_in_time_recovery {
    enabled = true
  }
}
