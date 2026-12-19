# Terraform deployment (AWS, GCP, Azure)

Provisions a small Linux VM, a firewall restricted to `allowed_cidr`, and a
static public IP on each cloud. Cloud-init installs Docker and, when
`app_repo_url` is set, clones this repository, builds the image, initializes the
PKI on first boot, and runs the API container.

This is demo infrastructure, not a production design: a single VM, no load
balancer, no managed database, and PKI data on the root disk.

## Prerequisites

- Terraform >= 1.5
- Cloud credentials: AWS environment/profile, `gcloud auth application-default login`,
  or `az login`
- An SSH key pair: `ssh-keygen -t ed25519 -f ~/.ssh/pkion`

## Usage (AWS example)

```bash
cd terraform/aws
terraform init
terraform plan \
  -var "allowed_cidr=$(curl -s https://ifconfig.me)/32" \
  -var "ssh_public_key=$(cat ~/.ssh/pkion.pub)" \
  -var "pkion_api_token=$(openssl rand -hex 24)" \
  -var "app_repo_url=https://example.com/you/PKIon.git"
terraform apply   # repeat the -var flags, or use a *.tfvars file
```

Use the same variables for `gcp` (also `-var project_id=...`) and `azure`
(also `-var ssh_public_key=...`). Prefer a `terraform.tfvars` file for repeated
runs, but never commit it (it contains the API token).

Without `app_repo_url`, Terraform only provisions the host with Docker
installed; deploy the app over SSH with `docker compose` from the repository.

## Variables

| Variable | Clouds | Purpose |
|---|---|---|
| `allowed_cidr` | all | CIDR allowed to reach SSH and the API (use your IP `/32`) |
| `pkion_api_token` | all | Bearer token required by the API (sensitive, 16+ safe chars) |
| `app_repo_url` | all | Optional HTTPS Git URL built and run by cloud-init |
| `api_port` | all | Host port for the API (default 8000) |
| `ssh_public_key` | AWS, Azure | Public key for the admin user |
| `region` / `project_id` | AWS / GCP | Placement |
| `location` | Azure | Placement |
| `instance_type` / `machine_type` / `vm_size` | AWS / GCP / Azure | VM size |

## Outputs

Each module exposes `public_ip`, `api_url`, and `ssh_command`.

## Cost and cleanup

The defaults use the smallest burstable instances, but any running VM bills
while it exists. Destroy everything when finished:

```bash
terraform destroy   # same -var flags as apply
```

## Security notes

- Restrict `allowed_cidr`; the API port is open to it and the demo API has no
  authorization beyond the bearer token.
- `pkion_api_token` is marked sensitive, but it still lands in Terraform
  state. Keep the state private (local backend by default, encrypted remote
  backend for teams).
- SSH is key-only on AWS/Azure. GCP uses project-level SSH keys.
- PKI data lives on the VM root disk. A real deployment needs a managed disk
  with backups, a managed container service, TLS termination, and secrets in
  a managed secret store.
