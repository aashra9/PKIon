terraform {
  required_version = ">= 1.5"
  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "~> 3.0"
    }
  }
}

provider "azurerm" {
  features {}
}

resource "azurerm_resource_group" "pkion" {
  name     = "${var.name_prefix}-rg"
  location = var.location
}

resource "azurerm_public_ip" "pkion" {
  name                = "${var.name_prefix}-pip"
  location            = azurerm_resource_group.pkion.location
  resource_group_name = azurerm_resource_group.pkion.name
  allocation_method   = "Static"
  sku                 = "Standard"
}

resource "azurerm_network_security_group" "pkion" {
  name                = "${var.name_prefix}-nsg"
  location            = azurerm_resource_group.pkion.location
  resource_group_name = azurerm_resource_group.pkion.name

  security_rule {
    name                       = "ssh"
    priority                   = 1001
    direction                  = "Inbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_port_range          = "*"
    destination_port_range     = "22"
    source_address_prefix      = var.allowed_cidr
    destination_address_prefix = "*"
  }

  security_rule {
    name                       = "api"
    priority                   = 1002
    direction                  = "Inbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_port_range          = "*"
    destination_port_range     = tostring(var.api_port)
    source_address_prefix      = var.allowed_cidr
    destination_address_prefix = "*"
  }
}

resource "azurerm_virtual_network" "pkion" {
  name                = "${var.name_prefix}-vnet"
  location            = azurerm_resource_group.pkion.location
  resource_group_name = azurerm_resource_group.pkion.name
  address_space       = ["10.42.0.0/16"]
}

resource "azurerm_subnet" "pkion" {
  name                 = "${var.name_prefix}-subnet"
  resource_group_name  = azurerm_resource_group.pkion.name
  virtual_network_name = azurerm_virtual_network.pkion.name
  address_prefixes     = ["10.42.1.0/24"]
}

resource "azurerm_network_interface" "pkion" {
  name                = "${var.name_prefix}-nic"
  location            = azurerm_resource_group.pkion.location
  resource_group_name = azurerm_resource_group.pkion.name

  ip_configuration {
    name                          = "primary"
    subnet_id                     = azurerm_subnet.pkion.id
    private_ip_address_allocation = "Dynamic"
    public_ip_address_id          = azurerm_public_ip.pkion.id
  }
}

resource "azurerm_network_interface_security_group_association" "pkion" {
  network_interface_id      = azurerm_network_interface.pkion.id
  network_security_group_id = azurerm_network_security_group.pkion.id
}

resource "azurerm_linux_virtual_machine" "pkion" {
  name                            = var.name_prefix
  resource_group_name             = azurerm_resource_group.pkion.name
  location                        = azurerm_resource_group.pkion.location
  size                            = var.vm_size
  admin_username                  = var.admin_username
  network_interface_ids           = [azurerm_network_interface.pkion.id]
  disable_password_authentication = true

  admin_ssh_key {
    username   = var.admin_username
    public_key = var.ssh_public_key
  }

  os_disk {
    caching              = "ReadWrite"
    storage_account_type = "Standard_LRS"
    disk_size_gb         = var.root_volume_size
  }

  source_image_reference {
    publisher = "Canonical"
    offer     = "0001-com-ubuntu-server-jammy"
    sku       = "22_04-lts-gen2"
    version   = "latest"
  }

  custom_data = base64encode(templatefile("${path.module}/../cloud-init.yaml.tftpl", {
    app_repo_url    = var.app_repo_url
    api_port        = var.api_port
    pkion_api_token = var.pkion_api_token
  }))
}
