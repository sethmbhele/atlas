"""Cloudflare DNS provider (frappe-platform home-lab fork).

Records live in an existing Cloudflare zone that contains the wildcard domain, for
example `stg.smmehub.co.za` inside zone `smmehub.co.za`. Cloudflare stores one record
per value, so a record set maps to all records of one name and type. A set member's
identifier is kept in the record comment. Cloudflare has no per-record health checks,
so health checks are recorded in their ID and always report healthy.
"""

from __future__ import annotations

import base64
import json
from typing import TYPE_CHECKING, override

import requests

from atlas.atlas.core.dns_providers import register
from atlas.atlas.core.dns_providers.base import DnsProvider, DnsProviderError, DnsRecord, HealthCheck

if TYPE_CHECKING:
	from atlas.atlas.doctype.atlas_settings.atlas_settings import AtlasSettings

API = "https://api.cloudflare.com/client/v4"
COMMENT_PREFIX = "atlas-id:"


class CloudflareError(DnsProviderError):
	"""Raised when Cloudflare rejects a provider request."""


@register
class CloudflareProvider(DnsProvider):
	"""Manage DNS records under the wildcard domain in one Cloudflare zone."""

	provider_type = "Cloudflare"
	credential_fields = ("cloudflare_api_token",)

	def __init__(self, settings: "AtlasSettings | None" = None) -> None:
		super().__init__(settings)
		self.session = requests.Session()
		self.session.headers["Authorization"] = (
			f"Bearer {self.settings.get_password('cloudflare_api_token', raise_exception=False) or ''}"
		)

	def _call(self, method: str, path: str, **kwargs) -> dict:
		try:
			response = self.session.request(method, f"{API}{path}", timeout=30, **kwargs)
			body = response.json()
		except (requests.RequestException, ValueError) as error:
			raise CloudflareError(f"Cloudflare {method} {path} failed: {error}") from error
		if not body.get("success"):
			raise CloudflareError(f"Cloudflare {method} {path} failed: {body.get('errors')}")
		return body

	@override
	def validate_settings(self) -> None:
		if "." not in self.domain_name:
			raise CloudflareError(f"Invalid Atlas wildcard domain: {self.settings.wildcard_domain}")

	@override
	def validate_credentials(self) -> bool:
		self._call("GET", "/user/tokens/verify")
		return True

	@override
	def bootstrap(self) -> None:
		self.settings.route53_dns_zone_id = self.create_zone(self.domain_name)
		self.upsert_records([DnsRecord(f"*.{self.domain_name}", "CNAME", [f"proxy.{self.domain_name}"], 3600)])
		self.settings.is_dns_setup_completed = 1
		self.settings.save()

	@override
	def find_public_zone_id(self, domain: str) -> str | None:
		"""Return the Cloudflare zone that contains the domain (the domain or a parent)."""
		labels = domain.removeprefix("*.").rstrip(".").split(".")
		for index in range(len(labels) - 1):
			candidate = ".".join(labels[index:])
			result = self._call("GET", "/zones", params={"name": candidate}).get("result") or []
			if result:
				return result[0]["id"]
		return None

	@override
	def create_zone(self, domain: str) -> str:
		if self.settings.route53_dns_zone_id:
			return self.settings.route53_dns_zone_id
		zone_id = self.find_public_zone_id(domain)
		if not zone_id:
			raise CloudflareError(f"No Cloudflare zone contains {domain}")
		return zone_id

	@property
	def zone_id(self) -> str:
		return self.create_zone(self.domain_name)

	def _list(self, name: str, record_type: str | None = None) -> list[dict]:
		params = {"name": name.rstrip(".").lower(), "per_page": 500}
		if record_type:
			params["type"] = record_type
		return self._call("GET", f"/zones/{self.zone_id}/dns_records", params=params).get("result") or []

	@staticmethod
	def _identifier(raw: dict) -> str | None:
		comment = raw.get("comment") or ""
		return comment.removeprefix(COMMENT_PREFIX) if comment.startswith(COMMENT_PREFIX) else None

	@override
	def get_records(
		self, name: str, record_type: str | None = None, identifier: str | None = None
	) -> list[DnsRecord]:
		sets: dict[tuple[str, str | None], DnsRecord] = {}
		for raw in self._list(name, record_type):
			if raw["type"] not in ("A", "AAAA", "CNAME", "TXT"):
				continue
			ident = self._identifier(raw)
			value = raw["content"]
			if raw["type"] == "TXT":
				value = value.removeprefix('"').removesuffix('"')
			key = (raw["type"], ident)
			if key in sets:
				sets[key].values.append(value)
			else:
				sets[key] = DnsRecord(raw["name"], raw["type"], [value], raw.get("ttl") or 300, ident)
		return [
			record
			for record in sets.values()
			if record_type in (None, record.record_type) and identifier in (None, record.identifier)
		]

	def _delete_set(self, record: DnsRecord) -> None:
		for raw in self._list(record.name, record.record_type):
			if self._identifier(raw) == record.identifier:
				self._call("DELETE", f"/zones/{self.zone_id}/dns_records/{raw['id']}")

	@override
	def upsert_records(self, records: list[DnsRecord], replaced: list[DnsRecord] | None = None) -> None:
		for record in replaced or []:
			self._delete_set(record)
		for record in records:
			self._delete_set(record)
			for value in record.values:
				payload = {
					"type": record.record_type,
					"name": record.name.rstrip("."),
					"content": f'"{value}"' if record.record_type == "TXT" else value,
					"ttl": max(60, record.ttl),
					"proxied": False,
				}
				if record.identifier:
					payload["comment"] = f"{COMMENT_PREFIX}{record.identifier}"
				self._call("POST", f"/zones/{self.zone_id}/dns_records", json=payload)

	@override
	def remove_records(self, records: list[DnsRecord]) -> None:
		for record in records:
			self._delete_set(record)

	@override
	def create_health_check(self, address: str, health_check: HealthCheck) -> str:
		data = json.dumps({"a": address, "h": health_check.host, "p": health_check.path})
		return "cf-" + base64.urlsafe_b64encode(data.encode()).decode().rstrip("=")

	@override
	def get_health_check(self, health_check_id: str) -> HealthCheck | None:
		if not health_check_id.startswith("cf-"):
			return None
		raw = health_check_id.removeprefix("cf-")
		data = json.loads(base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4)))
		return HealthCheck(data["h"], data["p"])

	@override
	def remove_health_check(self, health_check_id: str) -> None:
		return None
