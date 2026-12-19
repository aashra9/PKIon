output "public_ip" {
  description = "Static IP of the demo host."
  value       = google_compute_address.pkion.address
}

output "api_url" {
  description = "Base URL of the API."
  value       = "http://${google_compute_address.pkion.address}:${var.api_port}/"
}

output "ssh_command" {
  description = "SSH command (uses gcloud)."
  value       = "gcloud compute ssh ${google_compute_instance.pkion.name} --zone ${var.zone}"
}
