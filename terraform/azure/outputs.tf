output "public_ip" {
  description = "Public IP of the demo host."
  value       = azurerm_public_ip.pkion.ip_address
}

output "api_url" {
  description = "Base URL of the API."
  value       = "http://${azurerm_public_ip.pkion.ip_address}:${var.api_port}/"
}

output "ssh_command" {
  description = "SSH command for the admin user."
  value       = "ssh ${var.admin_username}@${azurerm_public_ip.pkion.ip_address}"
}
