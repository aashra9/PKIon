"""Minimal HashiCorp Vault PKI client for the demo (HTTP API via httpx)."""
import os
from dataclasses import dataclass

import httpx
from cryptography import x509
from cryptography.hazmat.primitives import serialization


@dataclass(frozen=True)
class VaultConfig:
    address: str
    token: str
    mount: str = "pki"
    role: str = "pkion"
    namespace: str | None = None

    @classmethod
    def from_env(cls) -> "VaultConfig":
        address = os.environ.get("VAULT_ADDR")
        token = os.environ.get("VAULT_TOKEN")
        if not address or not token:
            raise ValueError("VAULT_ADDR and VAULT_TOKEN are required for Vault issuance")
        return cls(
            address=address.rstrip("/"),
            token=token,
            mount=os.environ.get("VAULT_PKI_MOUNT", "pki"),
            role=os.environ.get("VAULT_PKI_ROLE", "pkion"),
            namespace=os.environ.get("VAULT_NAMESPACE") or None,
        )


class VaultError(ValueError):
    """Raised when Vault rejects a request or returns unusable data."""


class VaultPkiClient:
    """Thin wrapper over Vault's PKI secrets engine."""

    def __init__(self, config: VaultConfig, transport: httpx.BaseTransport | None = None):
        headers = {"X-Vault-Token": config.token}
        if config.namespace:
            headers["X-Vault-Namespace"] = config.namespace
        self._mount = config.mount
        self._role = config.role
        self._client = httpx.Client(
            base_url=config.address, headers=headers, timeout=10.0, transport=transport
        )

    def close(self) -> None:
        self._client.close()

    def _json(self, method: str, path: str, payload: dict | None = None) -> dict:
        response = self._client.request(method, path, json=payload)
        if response.status_code >= 400:
            try:
                errors = "; ".join(response.json().get("errors", []))
            except ValueError:
                errors = response.text
            raise VaultError(f"Vault {method} {path} failed ({response.status_code}): {errors}")
        try:
            return response.json().get("data") or {}
        except ValueError as exc:
            raise VaultError(f"Vault {method} {path} returned a non-JSON response") from exc

    def sign(self, csr_pem: bytes, *, common_name: str | None = None,
             dns_names: list[str] | None = None, ip_addresses: list[str] | None = None,
             ttl: str | None = None) -> x509.Certificate:
        payload: dict = {"csr": csr_pem.decode()}
        if common_name:
            payload["common_name"] = common_name
        if dns_names:
            payload["alt_names"] = ",".join(dns_names)
        if ip_addresses:
            payload["ip_sans"] = ",".join(ip_addresses)
        if ttl:
            payload["ttl"] = ttl
        data = self._json("POST", f"/v1/{self._mount}/sign/{self._role}", payload)
        if "certificate" not in data:
            raise VaultError("Vault response did not include a certificate")
        return x509.load_pem_x509_certificate(data["certificate"].encode())

    def revoke(self, serial: str) -> None:
        self._json("POST", f"/v1/{self._mount}/revoke", {"serial_number": serial})

    def crl(self, encoding: serialization.Encoding = serialization.Encoding.PEM) -> bytes:
        suffix = "/pem" if encoding is serialization.Encoding.PEM else ""
        response = self._client.get(f"/v1/{self._mount}/crl{suffix}")
        if response.status_code >= 400:
            raise VaultError(
                f"Vault GET crl failed ({response.status_code}): {response.text}"
            )
        return response.content
