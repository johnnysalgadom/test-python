"""Actualización de modelo AuditFindingNLP

Revision ID: 3956335c0a66
Revises: 8c93bfa5f7dc
Create Date: 2025-12-16 15:35:44.312922

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = '3956335c0a66'
down_revision: Union[str, Sequence[str], None] = '8c93bfa5f7dc'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""
    pass


def downgrade() -> None:
    """Downgrade schema."""
    pass
