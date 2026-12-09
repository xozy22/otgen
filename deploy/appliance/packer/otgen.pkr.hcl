# Builds the otgen controller and node qcow2 appliances (Debian 12 + Docker + agent/controller).
# Usage: packer build -var "role=controller" otgen.pkr.hcl   (and again with role=node)

packer {
  required_plugins {
    qemu = {
      source  = "github.com/hashicorp/qemu"
      version = "~> 1.1"
    }
  }
}

variable "role" {
  type    = string
  default = "node" # "controller" or "node"
}

variable "otgen_version" {
  type    = string
  default = "0.1.0"
}

source "qemu" "debian" {
  iso_url           = "https://cloud.debian.org/images/cloud/bookworm/latest/debian-12-genericcloud-amd64.qcow2"
  iso_checksum      = "none"
  disk_image        = true
  disk_size         = var.role == "controller" ? "40G" : "8G"
  format            = "qcow2"
  accelerator       = "kvm"
  cpus              = 2
  memory            = 2048
  headless          = true
  ssh_username      = "root"
  ssh_password      = "packer"
  ssh_timeout       = "20m"
  output_directory  = "output-${var.role}"
  vm_name           = "otgen-${var.role}.qcow2"
  cd_files          = ["cloud-init/${var.role}/*"]
  cd_label          = "cidata"
  shutdown_command  = "poweroff"
}

build {
  sources = ["source.qemu.debian"]

  provisioner "file" {
    source      = "../../../"
    destination = "/opt/otgen-src"
  }

  provisioner "shell" {
    environment_vars = ["OTGEN_ROLE=${var.role}", "OTGEN_VERSION=${var.otgen_version}"]
    scripts          = ["scripts/common.sh", "scripts/${var.role}.sh"]
  }
}
