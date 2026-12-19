terraform {
  required_version = ">= 1.5"
  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 5.0"
    }
  }
}

provider "google" {
  project = var.project_id
  region  = var.region
  zone    = var.zone
}

resource "google_compute_address" "pkion" {
  name   = "${var.name_prefix}-ip"
  region = var.region
}

resource "google_compute_firewall" "pkion" {
  name    = "${var.name_prefix}-fw"
  network = "default"

  allow {
    protocol = "tcp"
    ports    = ["22", tostring(var.api_port)]
  }

  source_ranges = [var.allowed_cidr]
  target_tags   = ["${var.name_prefix}-api"]
}

resource "google_compute_instance" "pkion" {
  name         = var.name_prefix
  machine_type = var.machine_type
  zone         = var.zone
  tags         = ["${var.name_prefix}-api"]

  boot_disk {
    initialize_params {
      image = "ubuntu-os-cloud/ubuntu-2204-lts"
      size  = var.root_volume_size
    }
  }

  network_interface {
    network = "default"
    access_config {
      nat_ip = google_compute_address.pkion.address
    }
  }

  metadata = {
    user-data = templatefile("${path.module}/../cloud-init.yaml.tftpl", {
      app_repo_url    = var.app_repo_url
      api_port        = var.api_port
      pkion_api_token = var.pkion_api_token
    })
  }

  service_account {
    scopes = ["cloud-platform"]
  }
}
