output "public_ip" {
  description = "Elastic IP of the demo host."
  value       = aws_eip.pkion.public_ip
}

output "api_url" {
  description = "Base URL of the API."
  value       = "http://${aws_eip.pkion.public_ip}:${var.api_port}/"
}

output "ssh_command" {
  description = "SSH command for the ubuntu user."
  value       = "ssh ubuntu@${aws_eip.pkion.public_ip}"
}
