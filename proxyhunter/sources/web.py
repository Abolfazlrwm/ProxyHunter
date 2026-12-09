"""HTTP based sources: user-defined URLs, subscriptions and public websites."""

from __future__ import annotations

from proxyhunter.core.exceptions import ConfigurationError
from proxyhunter.core.expiry import expiry_from_userinfo
from proxyhunter.sources.base import BaseSource, RawDocument, SourceContext


class UrlSource(BaseSource):
    """Generic user-defined URL; the format is auto-detected unless configured."""

    type_name = "url"
    required_fields = ("url",)

    def validate(self) -> None:
        url = self.definition.url or ""
        if not url.lower().startswith(("http://", "https://")):
            raise ConfigurationError(f"source {self.name!r}: url must start with http:// or https://")

    async def fetch(self, ctx: SourceContext) -> list[RawDocument]:
        response = await ctx.http.get(self.definition.url or "")
        return [self.document(response.text(), origin=response.url)]


class SubscriptionSource(UrlSource):
    """Subscription link (base64 / plain / Clash / sing-box); honours ``Subscription-Userinfo``."""

    type_name = "subscription"

    async def fetch(self, ctx: SourceContext) -> list[RawDocument]:
        response = await ctx.http.get(self.definition.url or "")
        expires = expiry_from_userinfo(response.headers.get("subscription-userinfo"))
        return [self.document(response.text(), origin=response.url, expires_at=expires)]


class WebsiteSource(UrlSource):
    """Public web page; HTML is parsed (links and text) unless a format is forced."""

    type_name = "website"

    async def fetch(self, ctx: SourceContext) -> list[RawDocument]:
        response = await ctx.http.get(self.definition.url or "")
        hint = "html" if self.definition.format == "auto" else self.definition.format
        return [self.document(response.text(), origin=response.url, format_hint=hint)]
