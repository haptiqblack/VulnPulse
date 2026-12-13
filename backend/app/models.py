"""Pydantic schemas and internal alert domain dataclasses."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Literal

from pydantic import BaseModel, Field

VulnStatus = Literal["catalog", "open", "acknowledged", "resolved", "ignored"]
UserRole = Literal["viewer", "analyst", "admin"]


class PsaTicketLinkOut(BaseModel):
    provider: str = "connectwise"
    channel_id: int
    channel_name: str = ""
    company_identifier: str = ""
    company_name: str = ""
    ticket_id: int
    ticket_url: str = ""
    remote_status: str = ""
    remote_closed: bool = False
    last_synced_at: str = ""


class BlogMentionOut(BaseModel):
    id: int
    feed_id: int
    feed_name: str
    feed_category: str = "Vendor Blog"
    title: str
    link: str = ""
    published_at: str | None = None


class VulnerabilityOut(BaseModel):
    cve_id: str
    title: str
    description: str
    vendor: str
    product: str
    cpe_matches: list[str] = Field(default_factory=list)
    cvss_score: float | None = None
    cvss_vector: str = ""
    severity: str = "UNKNOWN"
    epss_score: float | None = None
    epss_percentile: float | None = None
    epss_updated_at: str | None = None
    is_kev: bool = False
    kev_date_added: str | None = None
    kev_due_date: str | None = None
    kev_required_action: str = ""
    kev_known_ransomware: str = ""
    source: str = "nvd"
    references: list[str] = Field(default_factory=list)
    published_at: str | None = None
    last_modified_at: str | None = None
    matched_rules: list[dict[str, Any]] = Field(default_factory=list)
    psa_tickets: list[PsaTicketLinkOut] = Field(default_factory=list)
    blog_mention_count: int = 0
    blog_source_count: int = 0
    blog_mentions: list[BlogMentionOut] = Field(default_factory=list)
    status: VulnStatus = "open"
    triaged_by: str = ""
    triaged_at: str | None = None
    created_at: str
    updated_at: str


class VulnerabilityListResponse(BaseModel):
    items: list[VulnerabilityOut]
    total: int
    limit: int
    offset: int


class VulnerabilityStatusUpdate(BaseModel):
    status: VulnStatus
    reason: str = Field(default="", max_length=500)


class BaselineBacklogRequest(BaseModel):
    older_than_days: int | None = Field(default=None, ge=1, le=3650)
    before_date: str | None = Field(default=None, max_length=32)
    target_status: Literal["resolved", "ignored"] = "resolved"
    include_acknowledged: bool = False
    only_unticketed: bool = True
    dry_run: bool = False


class PsaManualTicketCreate(BaseModel):
    channel_id: int | None = None
    company_identifier: str | None = Field(default=None, max_length=120)
    company_name: str | None = Field(default=None, max_length=200)
    type_name: str | None = Field(default=None, max_length=120)
    subtype_name: str | None = Field(default=None, max_length=120)
    item_name: str | None = Field(default=None, max_length=120)
    priority_name: str | None = Field(default=None, max_length=120)
    initial_internal_note: str | None = Field(default=None, max_length=2000)


class PsaCompanyTicketsRequest(BaseModel):
    channel_id: int | None = None
    org_ids: list[int] | None = Field(default=None, max_length=100)
    type_name: str | None = Field(default=None, max_length=120)
    subtype_name: str | None = Field(default=None, max_length=120)
    item_name: str | None = Field(default=None, max_length=120)
    priority_name: str | None = Field(default=None, max_length=120)


class NinjaOneConfigUpdate(BaseModel):
    enabled: bool = False
    base_url: str = Field(default="https://app.ninjarmm.com", min_length=8, max_length=200)
    client_id: str = Field(default="", max_length=200)
    client_secret: str | None = Field(default=None, max_length=300)
    sync_interval_minutes: int = Field(default=240, ge=15, le=1440)
    per_company_tickets: bool = False
    max_company_tickets_per_cve: int = Field(default=10, ge=1, le=50)
    fallback_to_internal: bool = True


class NinjaOneOrgMapUpdate(BaseModel):
    cw_company_id: int | None = None
    cw_company_identifier: str = Field(default="", max_length=120)
    is_internal: bool = False


class CompanySyncRequest(BaseModel):
    channel_id: int | None = None


class PsaLinkTicketRequest(BaseModel):
    ticket_id: int = Field(..., ge=1)
    channel_id: int | None = None


class WatchlistRuleBase(BaseModel):
    name: str = Field(..., min_length=1, max_length=120)
    vendor_keyword: str = Field(default="", max_length=300)
    product_keyword: str = Field(default="", max_length=300)
    min_cvss: float = Field(default=0.0, ge=0.0, le=10.0)
    kev_only: bool = False
    min_blog_sources: int = Field(default=0, ge=0, le=20)
    enabled: bool = True
    channel_ids: list[int] = Field(default_factory=list)


class WatchlistRuleCreate(WatchlistRuleBase):
    pass


class WatchlistRuleUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=120)
    vendor_keyword: str | None = Field(default=None, max_length=300)
    product_keyword: str | None = Field(default=None, max_length=300)
    min_cvss: float | None = Field(default=None, ge=0.0, le=10.0)
    kev_only: bool | None = None
    min_blog_sources: int | None = Field(default=None, ge=0, le=20)
    enabled: bool | None = None
    channel_ids: list[int] | None = None


class WatchlistRuleOut(WatchlistRuleBase):
    id: int
    created_at: str
    updated_at: str


class WatchlistImportPayload(BaseModel):
    content: str | None = Field(default=None, max_length=1_000_000)
    rules: list[WatchlistRuleCreate] | None = Field(default=None, max_length=500)
    replace: bool = False


class ChannelConfigField(BaseModel):
    key: str
    label: str
    type: Literal["text", "password", "number", "select", "checkbox"] = "text"
    required: bool = False
    secret: bool = False
    placeholder: str = ""
    default: Any = ""
    options: list[str] = Field(default_factory=list)
    help: str = ""
    section: str = ""


class ChannelTypeMeta(BaseModel):
    channel_type: str
    display_name: str
    description: str
    config_fields: list[ChannelConfigField]


class ChannelCreate(BaseModel):
    name: str = Field(..., min_length=1, max_length=120)
    channel_type: str = Field(..., min_length=1, max_length=60)
    config: dict[str, Any] = Field(default_factory=dict)
    enabled: bool = True


class ChannelUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=120)
    config: dict[str, Any] | None = None
    enabled: bool | None = None


class ChannelOut(BaseModel):
    id: int
    name: str
    channel_type: str
    config: dict[str, Any]
    enabled: bool
    last_test_at: str | None = None
    last_test_status: str | None = None
    last_test_error: str | None = None
    created_at: str
    updated_at: str


class RssFeedCreate(BaseModel):
    name: str = Field(..., min_length=1, max_length=120)
    url: str = Field(..., min_length=8, max_length=500)
    category: str = Field(default="Advisory", max_length=60)
    enabled: bool = True
    notify_enabled: bool = False
    notify_channel_ids: list[int] = Field(default_factory=list)
    keyword_filter: str = Field(default="", max_length=300)


class RssFeedUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=120)
    url: str | None = Field(default=None, min_length=8, max_length=500)
    category: str | None = Field(default=None, max_length=60)
    enabled: bool | None = None
    notify_enabled: bool | None = None
    notify_channel_ids: list[int] | None = None
    keyword_filter: str | None = Field(default=None, max_length=300)


class RssFeedOut(BaseModel):
    id: int
    name: str
    url: str
    category: str
    enabled: bool
    notify_enabled: bool = False
    notify_channel_ids: list[int] = Field(default_factory=list)
    notify_seeded: bool = False
    keyword_filter: str = ""
    last_polled_at: str | None = None
    last_error: str | None = None
    created_at: str
    item_count: int = 0
    has_custom_icon: bool = False
    icon_version: str = ""


class CustomIconUpload(BaseModel):
    image_base64: str = Field(..., min_length=8, max_length=400_000)


class RssItemOut(BaseModel):
    id: int
    feed_id: int
    feed_name: str
    feed_category: str
    guid: str
    title: str
    link: str
    summary: str
    published_at: str | None = None
    cve_ids: list[str] = Field(default_factory=list)
    created_at: str
    icon_version: str = ""


class AlertHistoryOut(BaseModel):
    id: int
    cve_id: str
    stage: str
    channel_id: int | None = None
    channel_name: str
    channel_type: str
    rule_names: list[str] = Field(default_factory=list)
    status: str
    detail: str
    created_at: str


class SettingsOut(BaseModel):
    kev_poll_interval_minutes: int
    nvd_poll_interval_minutes: int
    rss_poll_interval_minutes: int
    psa_sync_interval_minutes: int
    nvd_api_key: str
    nvd_api_key_set: bool
    auto_seed_on_first_run: bool
    kev_seeded: bool
    kev_seeded_at: str
    kev_seeded_count: int
    nvd_last_mod_watermark: str
    retention_days: int
    public_url: str
    smtp_digest_enabled: bool
    smtp_digest_interval_minutes: int
    backup_enabled: bool = True
    backup_interval_hours: int = 24
    backup_retention_count: int = 7


class SettingsUpdate(BaseModel):
    kev_poll_interval_minutes: int | None = Field(default=None, ge=1, le=1440)
    nvd_poll_interval_minutes: int | None = Field(default=None, ge=5, le=1440)
    rss_poll_interval_minutes: int | None = Field(default=None, ge=5, le=1440)
    psa_sync_interval_minutes: int | None = Field(default=None, ge=1, le=1440)
    nvd_api_key: str | None = None
    auto_seed_on_first_run: bool | None = None
    retention_days: int | None = Field(default=None, ge=7, le=3650)
    public_url: str | None = None
    smtp_digest_enabled: bool | None = None
    smtp_digest_interval_minutes: int | None = Field(default=None, ge=5, le=1440)
    backup_enabled: bool | None = None
    backup_interval_hours: int | None = Field(default=None, ge=1, le=168)
    backup_retention_count: int | None = Field(default=None, ge=1, le=90)


@dataclass
class AlertPayload:
    cve_id: str
    title: str
    description: str
    vendor: str
    product: str
    cvss_score: float | None
    severity: str
    epss_score: float | None
    epss_percentile: float | None
    is_kev: bool
    kev_due_date: str | None
    kev_required_action: str
    kev_known_ransomware: str
    stage: str  # 'discovered' | 'kev_upgraded' | 'test'
    matched_rules: list[str] = field(default_factory=list)
    references: list[str] = field(default_factory=list)
    public_url: str = "http://localhost:8080"
    published_at: str | None = None


@dataclass
class ArticlePayload:
    feed_name: str
    feed_category: str
    title: str
    link: str
    summary: str
    published_at: str | None = None
    cve_ids: list[str] = field(default_factory=list)
    public_url: str = "http://localhost:8080"
    is_test: bool = False


@dataclass
class NotifyResult:
    ok: bool
    status: str  # 'sent' | 'skipped' | 'failed' | 'pending_digest'
    detail: str
    external_id: int | None = None
    external_status: str = ""
    external_url: str = ""
