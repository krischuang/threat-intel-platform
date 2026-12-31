output "service_url" {
  value = aws_apprunner_service.this.service_url
}

output "security_events_table" {
  value = aws_dynamodb_table.security_events.name
}

output "incidents_table" {
  value = aws_dynamodb_table.incidents.name
}
