"""SMTP STARTTLS and connection caps configurable from the UI

Revision ID: 20261220_0008_smtp_tls_connection_limits
Revises: 20261005_0007_multi_enterprise_apps
Create Date: 2026-12-20 00:00:00

Adds to the settings row:

  - smtp_max_connections / smtp_max_connections_per_ip — concurrent SMTP
    connection caps (0 = unlimited), defaults 200 / 20.
  - smtp_tls_enabled, smtp_tls_auth_require_tls, smtp_tls_require_starttls —
    STARTTLS switches (off / on / off).
  - smtp_tls_cert_pem (PEM chain) and smtp_tls_key_enc (Fernet-encrypted
    PEM private key).

Existing deployments keep working unchanged: STARTTLS stays off until a
certificate is configured and enabled on the "SMTP TLS" page.
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op


revision = "20261220_0008_smtp_tls_connection_limits"
down_revision = "20261005_0007_multi_enterprise_apps"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("settings") as batch:
        batch.add_column(
            sa.Column("smtp_max_connections", sa.Integer, nullable=False, server_default="200")
        )
        batch.add_column(
            sa.Column("smtp_max_connections_per_ip", sa.Integer, nullable=False, server_default="20")
        )
        batch.add_column(
            sa.Column("smtp_tls_enabled", sa.Boolean, nullable=False, server_default=sa.false())
        )
        batch.add_column(
            sa.Column("smtp_tls_auth_require_tls", sa.Boolean, nullable=False, server_default=sa.true())
        )
        batch.add_column(
            sa.Column("smtp_tls_require_starttls", sa.Boolean, nullable=False, server_default=sa.false())
        )
        batch.add_column(sa.Column("smtp_tls_cert_pem", sa.Text, nullable=True))
        batch.add_column(sa.Column("smtp_tls_key_enc", sa.Text, nullable=True))


def downgrade() -> None:
    with op.batch_alter_table("settings") as batch:
        for col in (
            "smtp_tls_key_enc",
            "smtp_tls_cert_pem",
            "smtp_tls_require_starttls",
            "smtp_tls_auth_require_tls",
            "smtp_tls_enabled",
            "smtp_max_connections_per_ip",
            "smtp_max_connections",
        ):
            batch.drop_column(col)
